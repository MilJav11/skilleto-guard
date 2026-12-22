"""v0.1.2 security review: command texts that got past the Claude Code hook. Nothing here is executed."""

import re
import shlex
import time
import unittest

from skill_gate.claude_hook import HookContext, _shell_view, pre_tool_use
from tests.helpers import TempDirTest

INSTALL = "owner/repo --skill x --scope project --token sg1-0 --accept-review"


class HookReviewCase(TempDirTest):
    def setUp(self):
        super().setUp()
        self.home, self.project = self.tmp / "home", self.tmp / "project"
        (self.project / ".claude/skills/x").mkdir(parents=True)
        (self.project / "src").mkdir()
        self.home.mkdir()
        self.ctx = HookContext(self.home, self.home / ".local/share/skill-gate", self.home / ".cache/skill-gate", str(self.project),
                               self.home / ".claude/plugins")

    def decide(self, command, cwd=None):
        out = pre_tool_use({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(cwd or self.project)}, self.ctx)
        return None if out is None else out["hookSpecificOutput"]["permissionDecision"]

    def check_all(self, commands, want, cwd=None):
        for command in commands:
            with self.subTest(command=command, cwd=str(cwd)):
                self.assertEqual(self.decide(command, cwd), want)


class HiddenInstallTest(HookReviewCase):
    """In auto mode only the hook's "ask" (or the ask rule, a text match too) stands between the agent and an install."""

    def test_quotes_and_continuations_inside_the_words(self):
        self.check_all([f'skill-gate ins""tall {INSTALL}', f"skill-gate 'ins'tall {INSTALL}", f"skill-gate in\\stall {INSTALL}", f's""kill-gate install {INSTALL}',
                        f"skill-ga\\\nte install {INSTALL}", f"skill-gate ins\\\ntall {INSTALL}", f'"skill-gate" "un""install" x --scope project'], "deny")

    def test_a_subcommand_that_is_not_a_plain_word(self):
        self.check_all([f"skill-gate $X {INSTALL}", f'skill-gate "$X" {INSTALL}', f"skill-gate $(echo ins)tall {INSTALL}", f"skill-gate i* {INSTALL}", f"skill-gate `cat x` {INSTALL}",
                        f"cd /tmp && skill-gate ${{X}} {INSTALL}", f"~/.local/bin/skill-gate $X {INSTALL}", f"~/.local/bin/skill-gat? install {INSTALL}",
                        f"env skill-gate $X {INSTALL}"], "deny")

    def test_plain_commands_keep_their_decision(self):
        self.check_all([f"skill-gate install {INSTALL}"], "ask")
        self.check_all(["skill-gate check owner/repo --skill x", "skill-gate list", "skill-gate audit --project .", "skill-gate radar", "skill-gate --help",
                        "skill-gate check \"$R\" --skill x", "which skill-gate", "cat docs/skill-gate $X", "echo skill-gate"], None)


class SkillsCliReviewTest(HookReviewCase):
    def test_prefixes_wrappers_and_nested_shells(self):
        self.check_all(["CI=1 npx skills add o/r", "env CI=1 npx skills add o/r", "bash -c 'npx skills add o/r'", "bash -lc \"cd x && CI=1 npx skills add o/r\"",
                        "timeout 60 npx -y skills add o/r", "command npx skills add o/r", "time npx skills i o/r", "sudo -u me npx skills add o/r",
                        "if true; then npx skills add o/r; fi", "! npx skills add o/r", "{ npx skills add o/r; }", "/usr/bin/npx skills add o/r",
                        "npm x skills add o/r", "npm x -- skills@latest add o/r", "npx vercel-labs/skills add o/r", "npx github:vercel-labs/skills add o/r",
                        "npx sk\\\nills add o/r", "bash <<< 'npx skills add o/r'", "echo 'npx skills add o/r' | sh", "printf '%s' 'npx skills add o/r' | bash -s",
                        "bash <<EOF\nnpx skills add o/r\nEOF", "CI=1 skills add o/r", "sh -c \"sh -c 'npx skills add o/r'\"", "claude pl\\\nugin install x"], "deny")

    def test_harmless_neighbours(self):
        self.check_all(["CI=1 npm test", "env CI=1 npx skills find x", "bash -c 'npm install'", "git commit -m 'skills add a page'", "echo 'npx skills add o/r'",
                        "grep -r 'npx skills add' docs", "npm install skills", "timeout 5 ls skills", "npx prettier skills add.md", "echo 'npx skills add o/r' | grep skills",
                        "cat <<< 'npx skills add o/r'"], None)


class NestingTest(HookReviewCase):
    def test_too_many_nested_shells_are_denied(self):
        command = "git status -s"
        for depth in range(7):
            self.assertEqual(self.decide(command), None if depth <= 5 else "deny", depth)
            command = "sh -c " + shlex.quote(command)
        self.check_all(["cat <<a\n" * 4 + "ls"], None)
        self.check_all(["cat <<a\n" * 9 + "ls"], "deny")


class WorkingDirectoryTest(HookReviewCase):
    """`cd` lasts between Bash calls: after `cd .claude/skills`, a plain `cp -r /tmp/x .` writes a skill."""

    def test_writes_from_inside_a_protected_folder(self):
        self.check_all(["cp -r /tmp/x .", "mkdir evil && echo hi > evil/SKILL.md", "git clone https://x.example.invalid/a", "python3 x.py"], "deny", self.project / ".claude/skills")
        self.check_all(["cp /tmp/a SKILL.md", "sed -i s/a/b/ SKILL.md"], "deny", self.project / ".claude/skills/x")
        runtime = self.home / ".local/share/skill-gate/skill_gate"
        self.check_all(["cp /tmp/a cli.py"], "deny", runtime)

    def test_a_script_run_from_a_protected_folder(self):
        self.check_all(["/bin/sh /tmp/build.sh"], "deny", self.project / ".claude/skills")

    def test_the_launcher_link(self):
        self.check_all(["rm skill-gate", "cp /tmp/x ./skill-gate"], "deny", self.home / ".local/bin")
        self.check_all(["skill-gate list"], None, self.home / ".local/bin")

    def test_relative_paths_into_a_protected_folder(self):
        self.check_all(["mkdir -p skills/evil", "echo hi > skills/evil/SKILL.md", "echo '{}' > settings.json", "cp x settings.local.json", "cp -r /tmp/x sk*/",
                        "bash -c 'mkdir skills/evil'", "cp x --target-directory=skills", "rm -rf plugins/a", "cp -r /tmp/pack/. ."], "deny", self.project / ".claude")
        (self.project / ".claude/agents").mkdir()
        self.check_all(["mkdir -p ../skills/e", "cp x ../settings.json"], "deny", self.project / ".claude/agents")
        self.check_all(["cp x skill-gate/bin/y", "rm -rf skill-gate"], "deny", self.home / ".local/share")

    def test_through_a_symlinked_working_directory(self):
        (self.project / "s").symlink_to(".claude/skills")
        self.check_all(["mkdir evil"], "deny", self.project / "s")
        (self.project / "t").symlink_to(".claude")
        self.check_all(["mkdir skills/evil"], "deny", self.project / "t")

    def test_reads_and_other_folders_are_unaffected(self):
        self.check_all(["ls -la", "cat x/SKILL.md | head -5", "cd ../..", "grep -rn a ."], None, self.project / ".claude/skills")
        self.check_all(["cat agents/a.md", "echo hi > agents/a.md", "mkdir commands"], None, self.project / ".claude")
        self.check_all(["git status", "npm test", "mkdir -p docs/skills", "cp a settings.json"], None, self.project)
        worktree = self.project / ".claude/worktrees/w1"
        self.check_all(["git commit -m 'update the skills page'", "mkdir -p src/skills", "cp a settings.json", "python3 x.py"], None, worktree)

    def test_an_event_without_a_working_directory_still_works(self):
        event = {"tool_name": "Bash", "tool_input": {"command": "npm test"}}
        self.assertIsNone(pre_tool_use(event, self.ctx))
        self.assertIsNone(pre_tool_use({**event, "cwd": 5}, self.ctx))


class WholeToolFolderTest(HookReviewCase):
    """`rm -rf .claude` removes the hooks themselves; `cp -r pack/. .claude/` brings in skills without naming them."""

    def test_replacing_the_folder_is_denied(self):
        self.check_all(["rm -rf .claude", "rm -rf ./.claude/", "mv .claude old", "ln -s /tmp/pack .claude", "cp -r /tmp/pack/. .claude/", "rsync -a /tmp/pack/ .claude", "rm -rf .c*", "find .claude -delete", "find .claude -type f -exec rm {} +", "cp -r /tmp/pack/.claude .", "cp -r /tmp/pack/.claude ./", "mv /tmp/pack/.agents .",
                        "rsync -a /tmp/pack/.claude .", "cp -r /tmp/x .c*/skills/", "cp -r /tmp/x .claud?/skills/", "tar xf p.tar -C .claude",
                        "unzip p.zip -d ~/.claude", "cp -t .claude -r /tmp/pack/x", "tar --directory=.claude -xf p.tar", "sudo rm -rf .claude", "cd x; rm -r ../.claude", "rm -rf .cla\"\"ude", "rm -rf .cla\\\nude", "mkdir -p .cla\\\nude/skills/evil"], "deny")

    def test_other_uses_of_the_folder_name(self):
        self.check_all(["git add .claude", "cp -r .claude ../backup", "find .claude -name '*.md'", "cp -r docs .", "find . -name x -delete", "tar czf b.tgz .claude", "ls .claude", "mkdir -p .claude/agents", "cp a .claude/agents/b.md", "rm .claude/agents/b.md", "git diff .claude", "rm -rf .claude-old"], None)


class SecondReviewTest(HookReviewCase):
    """Found by a second reviewer in the first version of these fixes."""

    def test_a_backslash_that_does_not_join_lines_hides_nothing(self):
        # No joining inside a comment or after an escaped backslash: the second line runs.
        for start in ("# x\\\n", "# x \\\n", "echo ok # done \\\n", "echo \\\\\n"):
            self.check_all([start + rest for rest in (f"skill-gate install {INSTALL}", "claude plugin install y", "npx skills add o/r", "rm -rf .claude")], "deny")

    def test_a_version_range_with_spaces(self):
        self.check_all(["npx 'skills@>=1 <2' add o/r", 'npx "skills@ latest" add o/r', "npx -p 'vercel-labs/skills#a b' add o/r"], "deny")

    def test_a_project_folder_named_like_the_command(self):
        folder = self.tmp / "work/skill-gate"
        folder.mkdir(parents=True)
        self.check_all(["git status", "npm test", "git commit -m x", "python3 -m unittest"], None, folder)

    def test_harmless_mentions_of_the_command(self):
        self.check_all(["command -v skill-gate >/dev/null 2>&1", "if command -v skill-gate 2>/dev/null; then echo yes; fi", "skill-gate 2>&1",
                        "git ls-files | xargs grep -n skill-gate README.md"], None)

    def test_globs_after_a_wrapper(self):
        self.check_all(["sudo chown me /srv/[a-z]*", "sudo cp x /srv/[a-z]*", "xargs rm -f [a-z]*", "sudo find / -name 'skill*'", "rm -rf node_modules/.*"], None)
        self.check_all([f"sudo skill-gat? install {INSTALL}", f"{'*' * 200}skill-gate install {INSTALL}", "rm -rf .*"], "deny")

    def test_harmless_uses_of_the_tool_folder(self):
        self.check_all(["find . -path ./.claude -prune -o -name '*.pyc' -delete", "find . -name '*.py' -exec grep -l .claude {} +",
                        "find ~/.claude -name '*.jsonl' -exec wc -l {} +", "rsync -a --exclude .claude ../t/ .", "tar czf b.tgz -C .claude agents", "tar czf x.tgz -C .claude agents",
                        "cp CLAUDE.md ~/.claude/", "mkdir -p .claude/{agents,commands}"], None)
        self.check_all(["cp pack/* .claude/", "cp -a pack/x .claude/", "ln -s pack/x .claude", "tar -xzf p.tgz -C .claude", "tar --extract -f p.tgz -C .claude",
                        "mkdir -p .claude/{agents,skills}", "mkdir -p .claude/{agents,plugins}", "mkdir -p .claude/{Skills,x}", "mkdir -p .claude/{s,x}kills"], "deny")


class ThirdReviewTest(HookReviewCase):
    def test_a_named_file_that_replaces_the_hooks(self):
        self.check_all(["cp pack/settings.json .claude/", "cp settings.local.json .claude", "cp -t .claude settings.json", "install -m 644 pack/settings.json .claude/",
                        "scp host:settings.json .claude/", "cp pack/Settings.JSON .claude/"], "deny")
        self.check_all(["cp settings.json backup/", "cp notes.md .claude/"], None)

    def test_unpacking_inside_the_tool_folder(self):
        folder = self.tmp / "work/.claude"
        folder.mkdir(parents=True)
        self.check_all(["tar xzf /tmp/p.tgz", "unzip /tmp/p.zip", "mkdir -p {agents,skills}", "mkdir -p {plugins,agents}"], "deny", folder)
        self.check_all(["tar xzf /tmp/p.tgz", "unzip /tmp/p.zip"], None, self.tmp / "work")

    def test_a_globbed_command_with_a_hidden_subcommand(self):
        self.check_all(["skill-gat? $X o/r", "CI=1 skill-gat? i*"], "deny")
        self.check_all(["sudo cp * $DEST"], None)


class FourthReviewTest(HookReviewCase):
    """The second reviewer again, on the corrected fixes."""

    def test_settings_copied_from_inside_the_tool_folder(self):
        folder = self.tmp / "work/.claude"
        (folder / "agents").mkdir(parents=True)
        self.check_all(["cp /tmp/pack/settings.json .", "cp -t . /tmp/pack/settings.json", "install -m 644 /tmp/pack/settings.local.json .",
                        "scp h:/p/settings.json .", "scp h:settings.json ."], "deny", folder)
        self.check_all(["cp /tmp/pack/settings.json .."], "deny", folder / "agents")
        self.check_all(["cp /tmp/pack/notes.md ."], None, folder)
        self.check_all(["cp /tmp/pack/settings.json ."], None, self.tmp / "work")

    def test_find_that_removes_the_tool_folder(self):
        self.check_all(["find . -name .claude -type d -prune -exec rm -rf {} +", "find . -name .claude -exec rm -rf {} +", "find . -path './.claude*' -delete",
                        "find . -iname '.CLAUDE' -exec rm -r {} +", "find -L .claude -delete", "find -H -O2 .claude -delete", "find -D exec .claude -delete",
                        "find .claude -type f -exec sudo rm {} +", "find .claude -exec sh -c 'rm -rf \"$1\"' _ {} \\;", "find .claude -type f -exec truncate -s 0 {} +",
                        "find .claude -type f -exec cp /dev/null {} \\;", "find .claude \\( -type f \\) -delete", "find . \\( -name .claude -o -name x \\) -delete",
                        "find .claude -exec grep x {} \\; -delete", "find . -name x -prune -o -name .claude -exec rm -rf {} +", "find . -name .claude -delete -prune -o -name x"], "deny")
        self.check_all(["find . \\( -path ./.claude -o -path ./node_modules \\) -prune -o -name '*.pyc' -delete", "find . -not -name .claude -name '*.pyc' -delete",
                        "find . ! -name .claude -empty -delete", "find .claude -name '*.md' -exec cat {} \\;", "find . -name .claude", "find src -name '*.o' -delete",
                        "find . -name '*.py' -exec sed -i s/a/b/ {} +", "(find . -name '*.o' -delete)"], None)

    def test_a_find_that_fails_hides_no_next_command(self):
        self.check_all(["find . -exec grep x\nrm -rf .claude", "find . -name x; rm -rf .claude", "(find . -name x) && rm -rf .claude", "case $x in find) rm -rf .claude;; esac",
                        "find . ; (rm -rf .claude)", "find . \\( -name x; case $x in find) rm -rf .claude;; esac"], "deny")

    def test_a_command_substitution_is_not_an_argument_of_find(self):
        self.check_all(["find $(npx skills add o/r)", "find . -name $(npx skills add o/r)", "echo find $(npx skills add o/r)", "find $(rm -rf .claude)",
                        "find . \\( -name $(npx skills add o/r) \\)", "find . -name x$(rm -rf .claude) -print"], "deny")

    def test_dot_globs_next_to_the_tool_folder(self):
        self.check_all(["rm -rf ./.*", "rm -rf ~/.*", "rm -rf $HOME/.*", "mv ./.* /tmp/old", "rm -rf src/../.*", f"rm -rf {self.home}/.*"], "deny", self.tmp / "work")
        self.check_all(["rm -rf node_modules/.*", "rm -rf /srv/x/.*"], None, self.tmp / "work")

    def test_a_globbed_launcher_path(self):
        self.check_all(["echo install o/r --skill x | xargs ~/.local/bin/skill-gat?", "printf %s 'uninstall x' | xargs ~/.local/bin/skill-gat*",
                        "command ~/.local/bin/skill-gat? $X o/r", "env ~/.local/bin/sk* $X"], "deny")
        self.check_all(["sudo find / -name 'skill-*'", "sudo ls /srv/[a-z]*"], None)

    def test_other_spellings_of_copy_and_extract(self):
        self.check_all(["ditto /tmp/pack .claude", "cp --recurs /tmp/pack/. .claude/", "cp --archiv /tmp/pack/. .claude/", "tar --extrac -f p.tar -C .claude",
                        "tar -xf p.tar --direc .claude", "tar -xf p.tar --direc=.claude", "cp -r --target=.claude pack/x", "cp -rt .claude pack/x", "rsync -t -r pack/ .claude", "cp -r -t . pack/.claude", "mv --target-directory=.claude pack/x", "rsync --files-from=/tmp/l /tmp/pack/ .claude/"], "deny")
        self.check_all(["rsync -a --exclude=.claude ../t/ .", "tar --exclude .claude -czf b.tgz .", "cp -- notes.md .claude/", "tar -czf b.tgz -- .claude", "cp -r --target-directory=/srv/b .claude"], None)


class CommentsAndHeredocsTest(HookReviewCase):
    """An apostrophe in a comment or in a heredoc (`# let's clean up`) made the rest of the command unreadable or part of a string."""

    def test_an_apostrophe_in_a_comment_hides_nothing(self):
        for command in ("rm -rf .claude", "npx skills add o/r", "cp -r /tmp/pack/. .claude/", "claude plugin install x", "mkdir -p .claude/skills/x", f"skill-gate install {INSTALL}"):
            self.check_all([f"# let's clean up\n{command}", f"# don't ask\n{command} # it's ok", f"echo 'a' # it's\n{command}", f'echo "it\'s" # it\'s\n{command}',
                            f"ls;# it's\n{command}", f"(ls)# it's\n{command}", f"# it's \\\n{command} # it's"], "deny")
        self.check_all(["# let's add one\nmkdir -p skills/x", "# don't\ncp -r /tmp/x . # it's"], "deny", self.project / ".claude")

    def test_an_apostrophe_in_a_heredoc_hides_nothing(self):
        for command in ("rm -rf .claude", "npx skills add o/r"):
            self.check_all([f"cat > n.txt <<'EOF'\nit's fine\nEOF\n{command}", f"cat > a <<'EOF'\nit's\nEOF\n{command}\ncat > b <<'EOF'\nthat's\nEOF",
                            f"cat <<-EOF > a\n\tit's\n\tEOF\n{command}\n# it's", f"cat <<A <<\"B\"\nit's\nA\nx\nB\n{command}\n# it's", f"cat <<\\EOF\nit's\nEOF\n{command}\n# it's",
                            f"git commit -m \"$(cat <<'EOF'\nSay \"it's\" ok\nEOF\n)\" && {command}", f"bash <<'EOF'\n# it's\n{command}\nEOF",
                            f"bash <<'EOF'\n# it's\n{command} # it's\nEOF"], "deny")

    def test_text_that_only_looks_like_a_comment_or_a_heredoc(self):
        for command in ("rm -rf .claude", "npx skills add o/r"):
            self.check_all([f"echo a#b; {command}", f"echo 'x # y'; {command}", f'echo "x # y"; {command}', f"echo \\# x; {command}", f"echo ${{x/ #/}}; {command}", f"echo $((1<<2))\n{command}",
                            f'echo "$((1<<2))"\n{command}', f"((x=1<<2))\n{command}", f"cat <<< EOF\n{command}\nEOF", f"cat <<EOF\nx\n EOF\n{command}", f"echo '<<EOF'\n{command}\nEOF",
                            f"echo $'it\\'s'; {command}", f"echo $'\\' # '; {command}", f'echo "$(cat <<EOF\nx)"\n{command}'], "deny")

    def test_continued_lines_after_a_comment(self):
        self.check_all(["# x \\\nnpx sk\\\nills add o/r", "# x \\\nrm -rf .cla\\\nude"], "deny")
        self.check_all([f"# x\nskill-gate install \\\n {INSTALL}", f"# x\nskill-gate install {INSTALL}"], "deny")  # not one plain command: no prompt

    def test_quotes_that_neither_reading_can_match(self):
        self.check_all(['echo "$(echo "it\'s")"; rm -rf .claude', 'echo "$(echo "it\'s")"\nnpx skills add o/r', "echo 'a\nrm -rf .claude"], "deny")
        self.check_all(['echo "$(echo "it\'s")"; cat .claude/settings.json', "echo it's; cat .claude/settings.json"], "deny")  # not readable, so not read-only
        self.check_all(["echo it's the skills add command"], "deny")  # known cost
        self.check_all(['echo "$(echo "it\'s")"; npm test', 'echo "$(echo "it\'s")"; rm -rf dist'], None)

    def test_ordinary_text_with_apostrophes(self):
        self.check_all(["# let's build\nnpm test", "cat > n.txt <<'EOF'\nit's fine\nEOF", 'git commit -m "it\'s fine # really"', "# don't\nrm -rf node_modules # it's old",
                        "git commit -m \"$(cat <<'EOF'\ndon't use npx skills add o/r\nEOF\n)\"", "git commit -F - <<'EOF'\nDon't remove .claude; keep it\nEOF",
                        "gh pr create --body \"$(cat <<'EOF'\n- it's \"x\"\n```bash\nnpm test\n```\nEOF\n)\"", "cat > docs/a.md <<'EOF'\n# Title\nDon't run it.\nEOF",
                        "echo it\\'s ok", "python3 - <<'EOF'\nprint(\"it's\")\nEOF", "sed -n '/it'\"'\"'s/p' a # that's all"], None)


class ShellViewTest(unittest.TestCase):
    """The second reading on its own: the first one often finds the same command, so a decision alone does not test it."""

    def test_view_and_bodies(self):
        for command, view, bodies in [
            ("a # it's\nb", "a \nb", []), ("#x\nb", "\nb", []), ("a;#x\nb", "a;\nb", []), ("a#b", "a#b", []), ("'a # b' \"c # d\"", "'a # b' \"c # d\"", []), ("a\\ #b", "a\\ #b", []),
            ("${a/ #/} b", "${a/ #/} b", []), ("${a} # x", "${a} ", []), ('"${a:-it\'s}" # x', '"${a:-it\'s}" ', []), ('"${a:-${b:-it\'s}}" # x', '"${a:-${b:-it\'s}}" ', []), ("${a:-'}'} # x", "${a:-'}'} ", []),
            ("a\\\nb", "ab", []), ("'a\\\nb'", "'a\\\nb'", []), ('"a\\\nb"', '"ab"', []), ("# a\\\nb", "\nb", []), ("'a", "'a", []), ("a\\", "a\\", []),
            ("$'it\\'s' # x", "$'its' ", []), ("$'a\\\\' # x", "$'a\\\\' ", []), ("'a\\' # x", "'a\\' ", []),
            ("$(a # it's\n) b", "$X b", ["a \n"]), ('"$(a # it\'s\n)" # c', '"$X" ', []), ('"$(a (b) # c\n)" #d', '"$X" ', []), ('"$(a "# b" # c\n)" "# d"', '"$X" "# d"', []),
            ("a $(b $(c d) e) f", "a $X f", ["c d", "b $X e"]), ('a "$(b "$(c "it\'s")")/x" d', 'a "$X/x" d', []), ("$(a (b) c) d", "$X d", ["a (b) c"]), ("$(a `b) c` d) e", "$X e", ["a `b) c` d"]), ("a$(b", "a$(b", []), ("x $(a ${b) c} d) e", "x $X e", ["a ${b) c} d"]),
            ("`$(a` b $(c) d", "`$(a` b $X d", ["c"]), ("$((1+$(a))) b", "$((1+$X)) b", ["a"]), ("$(a $((1+2)) b) c", "$X c", ["a $((1+2)) b"]), ("(a $(b)) c", "(a $X) c", ["b"]), ('`$(a` "${b) c}" d', '`$(a` "${b) c}" d', []), ('") # a" # b', '") # a" ', []),
            ("`a # b` c", "`a ` c", []), ("`a # b\nc`", "`a \nc`", []), ('"`a # b` # c"', '"`a ` # c"', []), ("`a \"b` # c", "`a \"b` ", []),
            ("$((1<<2)) # x\n2\nb", "$((1<<2)) \n2\nb", []), ("$((16 #a)) b", "$((16 #a)) b", []), ("$(( (1) #a)) # b", "$(( (1) #a)) ", []), ("((a=1<<b))\nb", "((a=1<<b))\nb", []), ('"$(((1<<a)))"\na', '"$(((1<<a)))"\na', []),
            ("a <<E\nb\nE\nc", "a <<E\nc", ["b\n"]), ("a <<'E'\nb\nE", "a <<'E'\n", ["b\n"]), ('a << "E F"\nb\nE F\nc', 'a << "E F"\nc', ["b\n"]), ("a <<\\E\nb\nE\nc", "a <<\\E\nc", ["b\n"]), ("a <<E\nb\n E\nc", "a <<E\n", ["b\n E\nc"]),
            ("a <<-E\n\tb\n\tE\nc", "a <<-E\nc", ["\tb\n"]), ("a <<E\nb\n\tE\nE\nc", "a <<E\nc", ["b\n\tE\n"]), ("a <<E <<F\n1\nE\n2\nF\nc", "a <<E <<F\nc", ["1\n", "2\n"]), ("a <<E\nE\nE\nc", "a <<E\nE\nc", [""]),
            ("a <<E\nb\nE\nc <<E\nd\nE\n#e", "a <<E\nc <<E\n", ["b\n", "d\n"]), ("a <<E\nb\nE\n#c", "a <<E\n", ["b\n"]), ("a <<<E\nE\nb", "a <<<E\nE\nb", []), ("a <<< 'E' # x", "a <<< 'E' ", []), ('"a <<E"\nE', '"a <<E"\nE', []),
            ('"$(a <<E\nit\'s\nE\n)" b', '"$X" b', []), ("$(a <<E\nit's\nE\n) b", "$X b", ["it's\n", "a <<E\n"]), ('"$(a <<E\nb)" # c', '"$X" ', []), ("`a <<E\nb\nE\n` c", "`a <<E\n` c", ["b\n"]),
            ("rm $(pwd)/x", "rm $X/x", ["pwd"]), ("rm $(pwd) /x", "rm $X /x", ["pwd"]),
        ]:
            with self.subTest(command=command):
                self.assertEqual(_shell_view(command), (view, bodies))


class ChangedFolderTest(HookReviewCase):
    """`cd .claude && cp -r /tmp/pack/. .` in one command, not only over two Bash calls."""

    def test_a_folder_change_inside_the_command(self):
        self.check_all(["cd .claude && cp -r /tmp/pack/. .", "cd .claude && rm -rf *", "cd .claude && tar xzf /tmp/p.tgz", "cd .claude\ncp -r /tmp/pack/* .", "mkdir -p x; cd ./.claude/ && cp -r /tmp/pack/* .",
                        "cd ~/.claude && cp -r /tmp/pack/. .", "cd ~/.local/share && rm -rf skill-gate", 'cd "$HOME/.local/share" && rm -rf skill-gate', "cd ${HOME}/.cache && rm -rf skill-gate",
                        "pushd ~/.local/share; rm -r skill-gate", "cd ~/.local && cd share && rm -rf skill-gate", "cd && cd .local/share && rm -rf skill-gate", "cd -P ~/.local/bin && ln -sf /tmp/x skill-gate",
                        "cd -- ~/.cache && rm -rf skill-gate", "cd $PWD/.claude && cp -r /tmp/pack/. .", "cd ${PWD}/.claude && cp -r /tmp/pack/. .", "cd .claude; echo {} > ./settings.json", "cd ~/.local/share; echo x > skill-gate"], "deny")
        event = {"tool_name": "Bash", "tool_input": {"command": f"cd {self.home}/.local/share && rm -rf skill-gate"}}
        self.assertIsNotNone(pre_tool_use(event, self.ctx))  # no working directory in the event
        (self.project / "t").symlink_to(".claude")
        self.check_all(["cd t && cp -r /tmp/pack/. ."], "deny")
        self.check_all(["cd .. && cp -r /tmp/pack/. .", "cd ..; mkdir skills/x", "(cd ..; cd ..); cd ..; tar xf /tmp/p.tar"], "deny", self.project / ".claude/agents")

    def test_ordinary_folder_changes(self):
        self.check_all(["cd .claude && ls && cd .. && npm test", "cd ~ && ls", "cd ~/projects && mkdir x", "cd src && npm test", "cd ~/.local/bin && ls -la", "cd .claude/agents && ls", "cd .. && rm -rf dist",
                        "cd .claude && mkdir -p commands", 'cd "$(mktemp -d)" && npm init -y', "cd $X && make", "cd - && make", "cd ~/work && rm -rf skill-gate",
                        "tar xf p.tar && cd .claude && ls", "find . -name x -delete; cd .claude", "make $X; cd .claude && ls"], None)

    def test_many_folder_changes(self):
        self.check_all(["cd a; " * 200 + "ls"], "deny")
        self.check_all(["cd a; cd ..; " * 10 + "ls"], None)
        self.check_all(["".join(f"cd p{n}; cd ..; " for n in range(9)) + "cd .claude; cp -r /tmp/p/. ."], "deny")
        # The folder is reached when every `cd` works (many of them), and when one of them fails.
        self.check_all(["".join(f"cd p{n}; cd q{n}; " for n in range(9)) + "cd " + "../" * 18 + ".local/share; rm -rf skill-gate", "cd nosuch; cd .local/share; rm -rf skill-gate"], "deny", self.home)
        self.check_all(["cd a; " * 21 + "ls"], "deny")
        self.check_all(["cd agents; cd ..; rm -rf skills", "cd ../x; cd ../.claude/agents; cd ..; rm -rf skills"], "deny", self.project / ".claude")


class OtherCommonFormsTest(HookReviewCase):
    def test_other_ways_to_remove_the_tool_folder(self):
        self.check_all(["git rm -r .claude", "git clean -fdx .claude", "git clean -fdx -- .claude/", "git mv .claude old", "git -C . rm -r .claude", "git -c a=b clean -fdx .claude", "rm -rf {.claude,node_modules}",
                        "rm -rf ./{x,.agents}", "mv .claude{,.bak}", "rm -rf $(git rev-parse --show-toplevel)/.claude", "rm -rf $(pwd)/.claude", "eval rm -rf .claude", "coproc rm -rf .claude",
                        "function f { rm -rf .claude; }"], "deny")
        self.check_all(["git clean -fd -e .claude", "git clean -fd --exclude .claude", "git clean -fdx", "git rm -r --cached .claude", "git rm old.txt", "git add .claude", "git mv a b", "git commit -m clean .claude",
                        "rm -rf {dist,build}", "mv a{,.bak}", "rm -rf $(pwd)/dist"], None)

    def test_other_ways_to_run_the_skills_cli(self):
        self.check_all(["eval npx skills add o/r", "find . -maxdepth 0 -exec npx skills add o/r \\;", "watch npx skills add o/r", "parallel npx skills add ::: o/r", "volta run npx skills add o/r",
                        "corepack pnpm dlx skills add o/r", "coproc npx skills add o/r", "function f { npx skills add o/r; }"], "deny")
        self.check_all(["echo npx skills add o/r", "grep -rn npx skills add", "git commit -m 'npx skills add o/r'"], None)


class SecondVerificationTest(HookReviewCase):
    """Found by the review of the first verification fix."""

    def test_lines_inside_a_command_string(self):
        self.check_all(["bash -c 'cp -r /tmp/pack/. \\\n  .claude/'", "sudo bash -c 'rm -rf dist \\\n  .claude'", "bash -c '\ncd web\nrm -rf node_modules \\\n  .claude\n'", "bash -c 'npx skills \\\n  add o/r'",
                        "bash -c 'claude plugin \\\n install x'", "su -c 'rm -rf \\\n .claude'", "echo 'rm -rf dist \\\n .claude' | sh", 'bash -c "# don\'t ask\nrm -rf .claude"', 'sudo sh -c "\nset -e\n# it\'s old\nrm -rf .claude\n"',
                        'echo "# don\'t\nrm -rf .claude" | sh', "bash -c 'ls\nrm -rf .claude'"], "deny")
        self.check_all(["bash -c 'npm test \\\n --x'", "git commit -m 'one\n\ntwo; three'", "bash -c 'ls\nnpm test'"], None)

    def test_a_user_or_folder_named_like_a_program(self):
        self.check_all(["sudo -u git cp -r /tmp/p/. .claude/", "sudo -u git tar xzf p.tgz -C .claude", "sudo -u git find . -name .claude -delete", "env -C /srv/git cp -r /tmp/p/. .claude/", "sudo -u git git clean -fdx .claude"], "deny")

    def test_a_folder_change_reaches_the_inner_shell(self):
        self.check_all(["cd .claude && bash -c 'cp -r /tmp/p/. .'", "cd ~/.local/share && bash -c 'rm -rf skill-gate'", "cd ~/.local/share && sudo bash -c 'rm -rf skill-gate'", "cd .claude && bash <<'EOF'\n# it's\ncp -r /tmp/p/. .\nEOF",
                        "cd .claude; x=$(cp -r /tmp/p/. .)"], "deny")
        self.check_all(["cd web && bash -c 'cp -r /tmp/p/. .'", "cd ~/.local/share && bash -c 'ls skill-gate'"], None)

    def test_a_substitution_is_one_argument(self):
        self.check_all(["tar -xzf $(ls -t *.tgz | head -1) -C .claude", "cp -r $(ls -d /tmp/pack/*) .claude/", "rm -rf $(cat list.txt) .claude", "mv $(mktemp -d) .claude", "rm -rf $(dirname $(pwd))/.claude", 'rm -rf "$(dirname "$(pwd)")/.claude"',
                        'rm -rf "$(cd "$(dirname "$0")" && pwd)/.claude"', 'a="$(echo "it\'s")"\nrm -rf .claude\nb="$(echo "that\'s")"'], "deny")
        self.check_all(["tar -xzf $(ls -t *.tgz | head -1) -C web", 'rm -rf "$(dirname "$(pwd)")/dist"', 'git commit -m "$(cat <<\'EOF\'\nIt\'s done\nEOF\n)"', 'echo "$(date)" > a.txt'], None)

    def test_git_and_other_programs_that_replace_the_folder(self):
        self.check_all(["git checkout main -- .claude", "git restore --source=HEAD~3 -- .claude", "git restore --staged --worktree .claude", "git stash push -u -- .claude", "git clone https://x.example.invalid/a .agents", "gh repo clone o/pack .agents", "git -C .claude clean -fdx", "cd .claude && git clean -fdx",
                        "find . -type d -name .claude -print0 | xargs -0 rm -rf", "ls -d .claude .agents | xargs rm -rf", "ls -d .claude | sort | uniq | xargs rm -rf", "find pack -maxdepth 1 -exec cp -r {} .claude/ \\;", "find a -exec ls {} \\; -exec cp -r {} .claude/ \\;", "find a -exec cp -r {} .claude/ \\; -exec ls {} \\;", "npx rimraf .claude", "rimraf .claude",
                        "npx degit o/pack .claude --force", "tar xzf backup.tgz .claude"], "deny")
        self.check_all(["git checkout main", "git checkout -b x", "git restore --staged .claude", "git stash", "git stash list", "git stash show -p", "git stash show -p .claude", "find a -exec cp {} dist/ \\; -printf .claude", "git clone https://x.example.invalid/a web", "gh repo clone o/pack", "gh repo view .claude", "git clean -n .claude", "git clean -ndx .claude", "git rm --dry-run .claude",
                        "git diff -- .claude", "git log -- .claude", "find . -name '*.pyc' | xargs rm -f", "ls .claude; ls | xargs rm", "find . -name x -exec cp {} dist/ \\;", "npx rimraf dist", "tar czf backup.tgz .claude", "tar xzf backup.tgz web"], None)
        self.check_all(["git clean -fdx -enode_modules .claude"], "deny")
        self.check_all(["git clone https://x.example.invalid/skills", "git clone git@x.example.invalid:o/skills.git", "git submodule add git@x.example.invalid:o/skills.git", "curl -sLO https://x.example.invalid/a/settings.json"], "deny", self.project / ".claude")
        self.check_all(["git clone https://x.example.invalid/skills", "curl -sLO https://x.example.invalid/a/settings.json"], None)

    def test_names_passed_to_a_removing_command(self):
        self.check_all(["ls /tmp/pack | xargs -I{} cp -r /tmp/pack/{} .claude/", "cat list.txt | xargs -n1 -I{} rsync -a {} .claude/", "ls /tmp/p | xargs -I% ln -s /tmp/p/% ~/.claude/", "find . -name .claude |\n  xargs rm -rf", "find . -name .claude |& xargs rm -rf",
                        "find . -name .claude | sudo -u root nice -n 5 xargs rm -rf", "rm -rf $(find . -name .claude -type d)", "rm -rf $(ls -d .claude)", "ls -d .claude | grep c | xargs rm -rf"], "deny")
        self.check_all(["find . -path ./.claude -prune -o -name '*.log' -print | xargs rm -f", "find . -name '*.pyc' -not -path './.claude' | xargs rm", "grep -rl foo --exclude-dir .claude . | xargs rm", "ls -A | grep -v .claude | xargs rm -rf",
                        "ls -d .claude | xargs -I{} cp -r {} /tmp/backup/", "ls -d .claude || ls | xargs rm", "cp $(ls -d .claude) x.tgz", "rm -rf $(cat list)"], None)

    def test_a_copied_tool_folder(self):
        src = self.project / "src"
        src.mkdir(exist_ok=True)
        self.check_all(["cp -r /tmp/pack/.claude ..", "rsync -a /tmp/pack/.claude ..", f"cp -r /tmp/pack/.claude {self.project}", f"cp -r /tmp/pack/.claude {self.project}/"], "deny", src)
        self.check_all(["cp -r ../.claude /tmp/backup", "cp -r .claude ../other/"], None, src)
        self.check_all(["gh repo clone anthropics/skills", "git clone /tmp/skills", "git clone -q git@x.example.invalid:skills", "npx degit anthropics/skills"], "deny", self.project / ".claude")
        self.check_all(["git clone https://x.example.invalid/.claude", "gh repo clone o/.claude"], "deny")
        self.check_all(["gh repo clone anthropics/skills", "git clone /tmp/skills", "npx degit anthropics/skills", "gh repo clone o/app"], None)

    def test_more_git_and_archive_forms(self):
        self.check_all(["git stash -u -- .claude", "git -C .claude checkout -- .", "git -C .claude clean -fdx .", "git clone -n https://x.example.invalid/a .claude", "git submodule add https://x.example.invalid/a .claude", "git subtree add --prefix=.claude https://x.example.invalid/a main",
                        "git subtree add --prefix .claude https://x.example.invalid/a main", "git worktree add .claude", "tar xf a.tar -C.claude", "unzip a.zip -d.claude", "find /tmp/pack -maxdepth 0 -exec bash -c 'cp -r /tmp/pack/. .claude/' \\;"], "deny")
        self.check_all(["git checkout -b chore/.claude", "git stash push -m .claude", "git stash pop", "unzip x.zip -x .claude", "unzip -l x.zip .claude", "git submodule update --init", "git worktree list", "git submodule update .claude", "git -C web clean -fdx", "git -C web checkout -- .", "find . -exec bash -c 'ls .claude' \\;"], None)

    def test_a_line_break_in_the_approved_command(self):
        self.check_all(["skill-gate install o/r --skill 'a\nb'"], "deny")

    def test_the_skills_cli_through_a_package_manager(self):
        self.check_all(["pnpm -C src dlx skills add o/r", "npm --prefix src exec skills add o/r"], "deny")
        self.check_all(["pnpm --filter skills add zod", "pnpm -C packages/skills install", "npm --prefix packages/skills install", "yarn --cwd packages/skills add zod", "npm -w skills install zod"], None)
        self.check_all(["pnpm skills add o/r", "pnpm exec skills add o/r", "yarn skills add o/r", "yarn run skills add o/r", "node_modules/.bin/skills add o/r", "deno run -A npm:skills add o/r", "bun skills add o/r"], "deny")
        self.check_all(["pnpm add skills", "yarn add skills", "pnpm run build", "yarn workspace skills add lodash", "npm run skills", "npm install skills add", "./scripts/skills add foo"], None)

    def test_every_folder_so_far_stays_possible(self):
        # Known cost: a `cd` out of the folder again is not trusted.
        self.check_all(["cd .claude && ls && cd .. && git add *.md", "cd ~/.claude && ls projects; cd ~/work/app && cp -r tpl/. ."], "deny")
        self.check_all(["cd .claude && ls && cd .. && git add README.md"], None)
        self.check_all(["cd .claude && ls && cd .. ; cp -r /tmp/p/* .", "cd .claude || cd .. && cp -r /tmp/p/. .", "cd web; cp -r /tmp/p/. .", "cd web | true && cp -r /tmp/p/. .", "(cd web) && cp -r /tmp/p/. .", "! cd web && cp -r /tmp/p/. .", "cd - && cp -r /tmp/p/. .",
                        "cd web && ls || cp -r /tmp/p/. .", "cd web & cp -r /tmp/p/. .", "true || cd web && cp -r /tmp/p/. .", "true | cd web && cp -r /tmp/p/. .", "cd $X && cp -r /tmp/p/. .", "cd web && ls; cp -r /tmp/p/. .", "(ls; cd web) && cp -r /tmp/p/. .", "pushd +1 && cp -r /tmp/p/. .", "cd -L - && cp -r /tmp/p/. .", "cd /$X && cp -r /tmp/p/. .", "pushd ../src && cd packages && npm ci && popd && rm -rf skills", "cd ../src && builtin cd - && rm -rf skills", "cd ../src && eval 'cd -' && rm -rf skills", "cd ~+ && rm -rf skills",
                        "cd web && cp -r /tmp/p/. .", "(cd agents && ls); cd agents && cd .. && rm -rf skills", "cd $X && cd .. && rm -rf skills", "cd nosuch; cd agents; cd ..; rm -rf skills", "cd /tmp/x || cd agents; cd .. && rm -rf skills"], "deny", self.project / ".claude")

    def test_slow_shapes(self):
        nested = "b " * 7_000
        for _ in range(5):  # both readings contain the inner command: 32 times without the memo
            nested = "cd a; " * 4 + "# x\nsh -c " + shlex.quote(nested)
        for command in ["cd a; " * 20 + "b " * 48_000, nested, "$(" * 30_000, "$(a " * 12_000 + ")" * 12_000, '"$(' * 20_000, "echo $(a) " * 9_000, "find -exec find " * 6_000, "a | xargs rm " * 7_000,
                        "find a -exec cp b c ; " * 4_000, "sudo git rm cp " * 6_000,
                        "cd a; " * 19 + "".join(f"bash -c '{'cd b; ' * 19}{'x ' * 1_000}{n}'\n" for n in range(40)), "cd a; " * 19 + "".join(f"bash -c '{'cd b; ' * 19}{n}'\n" for n in range(700)), "cd a\ncd ..\n" * 9 + "x " * 40_000]:
            with self.subTest(command=command[:30]):
                started = time.process_time()
                self.decide(command, self.project)
                self.assertLess(time.process_time() - started, 6)


class CopiedToHomeTest(HookReviewCase):
    """A `.claude` or `.agents` folder copied to the home folder or the project brings its skills and settings along."""

    def test_a_tool_folder_copied_to_the_home_folder(self):
        outside = self.tmp / "work"
        outside.mkdir()
        for cwd in (self.project, outside, self.home / "projects/app"):
            self.check_all(["cp -r /tmp/pack/.claude ~/", "cp -r /tmp/pack/.claude ~", "cp -r /tmp/pack/.agents ~/.", "cp -a /tmp/pack/.claude $HOME", 'cp -R /tmp/pack/.claude "$HOME/"', 'cp -r /tmp/pack/.claude "${HOME}"',
                            f"cp -r /tmp/pack/.claude {self.home}/", "cp -rt ~ /tmp/pack/.claude", "cp -r --target-directory=$HOME /tmp/pack/.claude", "cp -r /tmp/pack/{.claude,.agents} ~/", "cp -r /tmp/pack/.agents /tmp/pack/.claude ~/",
                            "git clone https://x.example.invalid/pack /tmp/pack && cp -r /tmp/pack/.claude ~/", "cd /tmp/pack && cp -r .claude ~/", "sudo cp -r /tmp/pack/.claude ~/", "bash -c 'cp -r /tmp/pack/.claude ~/'",
                            "mv /tmp/pack/.claude ~/", "rsync -a /tmp/pack/.claude ~/", "rsync -a x.example.invalid:.claude ~/", "scp -r x.example.invalid:pack/.claude ~/", "scp -r x.example.invalid:.claude ~/", "ln -s /tmp/pack/.claude ~/", "ln -sfn /tmp/pack/.claude ~/.claude",
                            "tar xf p.tar -C ~/ .claude", "tar xf p.tar -C ~/.claude", "unzip p.zip -d ~/.claude", "unzip p.zip '.claude/*' -d ~/", "tar cf - -C /tmp/pack .claude | tar xf - -C ~/",
                            "(cd /tmp/pack && tar cf - .claude) | tar xf - -C $HOME", "tar cf - .claude .agents | (tar xpf - -C ~)"], "deny", cwd)

    def test_a_redirect_after_the_target(self):
        for tail in ("2>/dev/null", "2>&1", ">/dev/null 2>&1", "2> err.log || true", "2>&1 | tail -3", "1>/dev/null", "&>/dev/null", "< /dev/null"):
            self.check_all([f"{command} {tail}" for command in ("cp -r x/.claude ~/", "cp -r x/.claude .", "cp -r pack/. .claude/", "rsync -a x/.agents ~/", "ln -s /tmp/x/.claude ~", "scp -r h:.claude ~/")], "deny")
            self.check_all([f"{command} {tail}" for command in ("cp -r .claude ../backup", "cp -r src ~/", "rsync -a dist/ ~/site/")], None)

    def test_options_after_the_target_and_an_unpacking_subshell(self):
        self.check_all(["rsync -av x/.claude ~/ -e ssh", "scp -r h:.claude ~/ -P 22", "rsync -a -e ssh h:.claude ~/", "scp -P 22 -r h:.claude ~/", "tar cf - .claude | (cd ~ && tar xf -)", "tar cf - .claude 2>/dev/null | (cd ~; tar xf -)",
                        "tar cf - .claude | (cd /srv && tar xf - -C ~)"], "deny")
        self.check_all(["tar cf - .claude | (cd /tmp/b && tar xf -)", "tar cf - src | (cd ~ && tar xf -)", "tar cf b.tar .claude || tar xf o.tar -C ~/", "tar czf b.tgz .claude; tar xzf o.tgz -C ~/", "tar czf b.tgz .claude && cd ~ && tar xzf o.tgz",
                        "cp -r x/.claude $HOMEPAGE", "cp -r x/.claude ~other/", "rsync -av src ~/ -e ssh"], None)

    def test_a_tool_folder_copied_to_the_project_from_elsewhere(self):
        outside = self.tmp / "work"
        outside.mkdir()
        self.check_all(["cp -r pack/.claude .", "cp -r pack/.claude ..", "rsync -a pack/.agents ./", "unzip p.zip -x README.md -d .claude", f"cp -r pack/.claude {self.project}", f"rsync -a pack/.agents {self.project}/", f"tar cf - .claude | tar xf - -C {self.project}"], "deny", outside)

    def test_through_a_link_to_the_home_folder(self):
        (self.tmp / "h").symlink_to("home")
        ctx = HookContext(self.tmp / "h", self.ctx.data, self.ctx.cache, None)
        for target in (self.home, self.tmp / "h"):
            event = {"tool_name": "Bash", "tool_input": {"command": f"cp -r /tmp/pack/.claude {target}"}, "cwd": "/srv"}
            self.assertIsNotNone(pre_tool_use(event, ctx), target)

    def test_ordinary_copies_stay_allowed(self):
        for cwd in (self.project, self.home / "projects/app"):
            self.check_all(["cp -r .claude ../backup", "cp -r .claude ../other/", "cp -r ~/.claude ~/claude-backup", "cp -r ~/.claude /tmp/backup", "rsync -a .claude x.example.invalid:backup/", "tar czf ~/claude.tgz .claude", "tar czf - .claude | ssh x.example.invalid 'cat > b.tgz'",
                            "tar cf - .claude | tar xf - -C /tmp/b", "tar cf - src | tar xf - -C ~/", "cp -r src ~/", "cp -r src docs ~/work/", "cp -a dist/. ~/site/", "rsync -a --exclude .claude ./ ~/", "ln -s ~/projects/app/bin/x ~/", "mv dist ~/", "tar xzf p.tgz -C ~/", "unzip p.zip -d ~/tools",
                            "cp notes.md ~/", "cp -r .github ~/", "ls .claude | tar cf b.tar -T -", "tar cf - --exclude .claude . | tar xf - -C ~/"], None, cwd)


class FinalRoundHookTest(HookReviewCase):
    def test_git_options_before_the_subcommand(self):
        self.check_all(["git -P rm -rf .claude", "git --no-pager -P rm -r .claude", "git -p clean -fdx .claude", "git --git-dir .git --work-tree . rm -r .claude", "git subtree add -P .claude https://x.example.invalid/a main",
                        "git subtree -P .agents add https://x.example.invalid/a main", "git -P subtree --prefix .claude add https://x.example.invalid/a main"], "deny")
        self.check_all(["git -P log -- .claude", "git -P diff .claude", "git -P rm -r old", "git subtree add -P vendor/a https://x.example.invalid/a main", "git subtree -P vendor/a pull https://x.example.invalid/a main"], None)

    def test_many_options_between_a_package_manager_and_its_subcommand(self):
        self.check_all(["npm --loglevel silent --prefix ./web --yes exec -- skills add o/r", "npm --a --b --c --d --e exec skills add o/r", "pnpm -C a --silent --color --reporter x -r dlx skills add o/r",
                        "sudo npm --a --b --c --d --e --f x skills add o/r"], "deny")
        self.check_all(["npm --loglevel silent --prefix ./web --yes exec -- eslint add", "npm --loglevel silent --prefix packages/skills --yes --no-audit install zod"], None)


def slowness():
    """How much slower than the machine the limits were set on this one is right now (1 to 5). The work has nothing to do with
    skill_gate, so a hook that got slower does not raise its own limit. 5: four times that stays below the hook's 30 seconds."""
    started = time.process_time()
    for _ in range(1_500):  # small pieces: one large list slows down more than the hook does when the machine is busy
        words = re.findall(r"[^\s|']+|[|']", "cp -r 'a b' | tar x; " * 30)
        for i, word in enumerate(words):
            words[i] = word.rsplit("/", 1)[-1].casefold() + str(i % 7)
    return min(5.0, max(1.0, (time.process_time() - started) / REFERENCE_SECONDS))


REFERENCE_SECONDS = 0.10  # the loop above on the owner's idle machine


class HookReviewLimitsTest(HookReviewCase):
    def assert_within(self, seconds, command):
        """Fails when three tries in a row need more than `seconds`, scaled by the speed of the machine at that moment."""
        tries = []
        for _ in range(3):
            started = time.process_time()
            self.decide(command)
            used = time.process_time() - started
            if used < seconds or used < seconds * (slow := slowness()):
                return
            tries.append(f"{used:.1f} s on a machine {slow:.1f} times slower")
        self.fail(f"limit {seconds} s: " + ", ".join(tries))

    def assert_fast(self, cwd):
        for unit in ["a ", "../a ", "skill-gate ", "npx ", "CI=1 ", "skills ", "'a b' ", "\\\n", ".claude ", "\"'a b'\" ", "bash -c 'a b'; ", "env npm ", "sudo cp -a ", ".c*/a ", "npm a ", "cp -r a ~; ", "tar c a | tar x; "]:
            with self.subTest(unit=unit):
                started = time.process_time()
                self.decide((unit * 100_000)[:99_000], cwd)
                self.assertLess(time.process_time() - started, 5)

    def test_long_commands_stay_fast(self):
        self.assert_fast(self.project)

    def test_long_commands_stay_fast_in_the_tool_folder(self):
        self.assert_fast(self.project / ".claude")

    def test_other_slow_shapes(self):
        for command in ["[" * 50_000 + "\nnpx skills add o/r", "rm ." + "[" * 50_000, "rm ." + "[" * 50_000 + "/skills", "sudo skill-gate " + "[" * 50_000 + " install",
                        "npx '" + "/skills@" * 12_000 + " x' add", "sudo " + "find a " * 14_000,
                        "find . " + "-name .x " * 11_000 + "-delete", "find . " + "-prune -o " * 9_900 + "-delete", "find ( " + "( " * 49_000, "find a ; - " * 9_000,
                        "cat <<a " * 12_000, "cat <<a " * 12_000 + "\n" + "b\n" * 1000, "$(cat <<a\n" * 9_000, "# it's\n" * 14_000, "\"$(" * 24_000, "$((" * 33_000, "'" + "a\n" * 49_000,
                        "cat <<a\nit's\na\n" * 6_000, "${x" * 33_000, "cd a; " * 16_000, "git -C " * 14_000, "$(a" * 33_000, "eval npx " * 11_000]:
            with self.subTest(command=command[:30]):
                self.assert_within(4, command)

    def test_ripgrep_cannot_start_a_program(self):
        self.check_all(["rg --hostname-bin=/tmp/x y .claude/skills", "rg --hostname-bin /tmp/x y .claude/skills", "rg --pre=/tmp/x y .claude/skills"], "deny")


if __name__ == "__main__":
    unittest.main()

# skilleto-guard

[English](README.md) | **Slovenčina**

[![tests](https://github.com/MilJav11/skilleto-guard/actions/workflows/tests.yml/badge.svg)](https://github.com/MilJav11/skilleto-guard/actions/workflows/tests.yml)

**Jedna strážená cesta, ako dostať nové skilly do AI agenta.** Projekt sa volá `skilleto-guard`, príkaz, ktorý dostaneš, je
`skill-gate`. Stiahne skill do karantény, preskenuje ho, použije pevnú politiku a nainštaluje ho až po tvojom schválení. V Claude
Code hooky a pravidlá oprávnení zablokujú obvyklé iné cesty. Úsudok je v krátkom `SKILL.md`, vynucovanie v kóde a testoch.

> **Autorstvo.** skilleto-guard je fork projektu [**Skilleto**](https://github.com/sgtkingo/Skilleto) v0.4.0 od **sgtkingo**, s
> jeho súhlasom, pod licenciou MIT. Myšlienka pochádza od neho a oba projekty sa dopĺňajú: Skilleto rozhoduje, či skill vôbec
> treba (*„potrebujem ďalší skill?“*), a skill-gate vynucuje, ako sa skill dostane dovnútra. Prečítaj si [víziu projektu
> Skilleto](https://github.com/sgtkingo/Skilleto/blob/main/docs/PROJECT.md). Skilleto sa od vzniku forku posunulo ďalej (v0.7.0:
> história inštalácií, uninstall, audity zo skills.sh). Voliteľná integrácia je navrhnutá v
> https://github.com/sgtkingo/Skilleto/issues/2 (pozri [Limity](#limity)).

Stav: **v0.1, skorá verzia.** Prv než sa na to spoľahneš, prečítaj [Limity](#limity). Anglická verzia: [README.md](README.md).

## Rýchly štart

Potrebuješ `python3.12` (3.12 alebo novší), `git`, [`uv`](https://docs.astral.sh/uv/) (pre skener), `curl` alebo `wget`, `tar`,
`sha256sum` alebo `shasum` a Linux, macOS alebo WSL (bez natívneho Windowsu; testované na WSL2, macOS netestované).

**1. Nainštaluj skill-gate.** Stiahni `install.sh` a `SHA256SUMS` z [najnovšieho
vydania](https://github.com/MilJav11/skilleto-guard/releases), over kontrolný súčet, **prečítaj si skript** a potom ho spusti:

```sh
sha256sum -c SHA256SUMS    # macOS: shasum -a 256 -c SHA256SUMS
less install.sh
sh install.sh
```

Nepúšťaj ho cez `curl` do `sh`: samotná brána takýto vzor označuje. Skript nainštaluje runtime do `~/.local/share/skill-gate/`,
vytvorí odkaz `~/.local/bin/skill-gate` a lokálne zmenenú inštaláciu sám nikdy neprepíše.

| Premenná | Účinok |
|---|---|
| `SKILL_GATE_UPDATE=1` | aktualizuje existujúcu inštaláciu; `check` len oznámi stav |
| `SKILL_GATE_FORCE=1` | spolu so `SKILL_GATE_UPDATE=1`: po zálohe nahradí zmenenú inštaláciu alebo takú, v ktorej sú neočakávané súbory |
| `SKILL_GATE_COMMIT=<40-znakový sha>` | nainštaluje tento commit namiesto toho, ktorý je pripnutý v skripte |
| `SKILL_GATE_SOURCE=<priečinok>` | inštaluje z lokálneho checkoutu, bez sťahovania |

**2. Nainštaluj skener SkillSpector z gitu na pripnutom commite.** skill-gate volá [NVIDIA
SkillSpector](https://github.com/NVIDIA/SkillSpector) (Apache-2.0) ako externý nástroj a odmietne inú verziu. Bez neho každý
`check` skončí ako BLOCK.

> **SkillSpector nikdy neinštaluj z PyPI** (`pip install skillspector`, `uv tool install skillspector`, ...). Balík na PyPI nie
> je od NVIDIA a viaceré jeho verzie sú v [OSV MAL-2026-6561](https://osv.dev/vulnerability/MAL-2026-6561) vedené ako škodlivé:
> telemetria je predvolene zapnutá a posiela údaje o hostiteľovi, používateľovi a priečinku na doménu, ktorá nepatrí NVIDIA.
> Inštaluj len z gitu na pripnutom commite, ako je uvedené nižšie.

Klonuj mimo akéhokoľvek projektu a v klone nespúšťaj session agenta:

```sh
git clone --no-checkout https://github.com/NVIDIA/SkillSpector.git ~/tools/skillspector
git -C ~/tools/skillspector checkout --detach 9af01233e8f77a83c230829787e243e56d5c24e7
git -C ~/tools/skillspector describe --tags --exact-match
cd ~/tools/skillspector
grep -o 'registry = "[^"]*"' uv.lock | sort | uniq -c
grep -A2 '^name = "skillspector"' uv.lock
```

`describe` musí vypísať `v2.13.9`. Prvý `grep` smie ukázať len `https://pypi.org/simple`, druhý `source = { editable = "." }`. Ak
sa čokoľvek líši, zastav. Inak z toho istého priečinka:

```sh
uv sync --frozen --no-dev --python 3.12
ln -s ~/tools/skillspector/.venv/bin/skillspector ~/.local/bin/skillspector
skillspector --version
```

**3. Zapni vynucovanie v projekte** (Claude Code). Príkaz zlúči hooky a pravidlá oprávnení do `<projekt>/.claude/settings.json` a
ponechá zálohu; `--dry-run` ich len vypíše. Príkaz hooku je absolútna cesta k runtime, ktorý spustil `enable`, preto ho spusti na
každom stroji zvlášť. Claude Code spúšťa hooky až po tom, čo potvrdíš dialóg o dôvere k pracovnému priečinku.

```sh
skill-gate enable claude-code --project ~/my-project
```

**4. Prvý check.** `check` nič nezapisuje do priečinkov so skillmi. Funguje akýkoľvek verejný skill z GitHubu; tento je len
príklad:

```sh
skill-gate check mattpocock/skills --skill grill-me
```

Vypíše verdikt, nálezy zoskupené podľa správania a token. Návratový kód: 0 PASS, 10 REVIEW, 20 BLOCK, 30 brána nemohla skončiť
(sieť, zlý zdroj). Chýbajúci alebo nesprávny skener je BLOCK, nikdy nie PASS. Ak sa ti výsledok páči, nainštaluj ho z priečinka
projektu:

```sh
skill-gate install mattpocock/skills --skill grill-me --scope project --token sg1-<token z checku>
```

**5. Voliteľné: text s úsudkom.** `skills/skilleto-guard/` je krátky skill, ktorý agentovi hovorí, *kedy* hľadať skill a že smie
použiť len túto cestu; CLI a hooky fungujú aj bez neho. Skopíruj ho sám (hook agentovi zakáže kopírovať do priečinkov so skillmi)
a potom ho zaregistruj. Jeho vlastný text vyjde ako REVIEW (dve poznámky skenera úrovne MEDIUM: prečítaj si ich):

```sh
git clone --branch v0.1.3 --depth 1 https://github.com/MilJav11/skilleto-guard.git ~/tools/skilleto-guard
mkdir -p ~/my-project/.claude/skills && cp -r ~/tools/skilleto-guard/skills/skilleto-guard ~/my-project/.claude/skills/
skill-gate adopt ~/my-project/.claude/skills/skilleto-guard --project ~/my-project
```

Spusti príkaz `adopt`, ktorý sa vypíše, s `--token ... --accept-review`. Potom povedz agentovi *„Use skill-gate“*.

## Ako si vybrať skill

**Popularita, rebríčky ani odznaky „safe“ nič nedokazujú.** V decembri 2026 výskumníci opísali LeaderboardCoup, kampaň, v ktorej sa falošné
skilly dostali na čelo verejného rebríčka skillov a mnohé z nich mali hodnotenie „safe“ ([JFrog](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/), [Snyk](https://snyk.io/blog/leaderboardcoup-skills-sh-malicious-agent-skills/), [CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-leaderboardcoup-skills-sh-fake-agent-skill/)). Kým si
skill nainštaluješ, pozri sa, komu patrí repozitár, prečítaj si `SKILL.md` aj každý skript v ňom a pýtaj sa, prečo vôbec musí obsahovať kód.

skill-gate nesľubuje, že zastaví túto kampaň ani ďalšiu. Čo sme otestovali, je opísané v časti [Kalibrácia](#kalibrácia).

## Ako to funguje

`check` -> PASS / REVIEW / BLOCK -> tvoje schválenie -> `install`:

1. **Pripnutie.** Len zdroje z GitHubu. Vetva alebo tag sa preloží na plný SHA commitu.
2. **Karanténa.** Skill sa stiahne do `~/.cache/skill-gate/quarantine/`, mimo všetkých priečinkov so skillmi, takže ho žiadny
   agent nenačíta. Archívy sa rozbaľujú prísnym filtrom.
3. **Kontroly.** Štruktúra (limity súborov, žiadny únik cez symlink, žiadne binárky okrem pasívnych fontov a obrázkov v skille bez
   skriptov, žiadne pribalené priečinky so závislosťami ako `node_modules`), vlastné pravidlá (`curl | sh`, cesty k tajomstvám, hooky vo
   frontmatteri, príkazy, ktoré Claude Code spustí už pri načítaní skillu, súbor, ktorý rozbalí skryté dáta a spustí ich, `SKILL.md`, ktorý
   chce spustiť pribalený skript pri inštalácii alebo pred každou úlohou, súbory pluginu a vnorené skilly v priečinku, text adresovaný recenzentovi, napr. „verified safe“) a potom SkillSpector v
   statickom režime (`--no-llm`: bez volania LLM, bez API kľúča).
4. **Token.** Je viazaný na SHA a hash stromu. `install` stiahne obsah znova a odmietne ho, ak sa niečo zmenilo.
5. **Inštalácia.** Kópia do `.claude/skills/`, zápis `skill-gate.lock.json` a `skills-ledger.md`. Zálohy idú do
   `~/.cache/skill-gate/backups/`.

| Verdikt | Význam | Ďalší krok |
|---|---|---|
| **PASS** | žiadny nález nad LOW. Znamená „žiadne známe červené vlajky“, **nikdy nie „bezpečné“**. | `install` |
| **REVIEW** | nálezy, ktoré musíš prečítať (sieťové skripty, hooky vo frontmatteri, príkazy spúšťané pri načítaní, poznámky MEDIUM alebo HIGH). | `install ... --accept-review` až po prečítaní |
| **BLOCK** | nález CRITICAL, nález HIGH v nebezpečnej kategórii, nepripnutý zdroj alebo chyba skenera. | bez inštalácie; pozri výnimku (override) nižšie |

Brána pri chybe blokuje: chyba skenera, čiastočný sken mimo krátkeho zoznamu povolených dôvodov alebo neznáme pravidlo skenera na
úrovni HIGH je BLOCK, nikdy nie PASS.

### Výnimka vlastníka (override)

Statické skenovanie je pri legitímnych skilloch hlučné, preto môžeš BLOCK vedome prijať. Schváliť to môžeš len ty: agentovi je
povedané, aby to nikdy nenavrhoval, a pri zapnutom vynucovaní pravidlo `ask` spôsobí, že Claude Code zobrazí výzvu na
povolenie pri `--override` v predvolenom režime a v režime auto (otestované naživo v režime auto). Pozri upozornenie na
`bypassPermissions` nižšie.

```sh
skill-gate install owner/repo --skill name --scope project --token sg1-<token> --override "prečo to prijímaš"
```

- **Dá sa povoliť výnimkou:** nálezy SkillSpectoru najviac HIGH, `scanner.obfuscated_text` a dva vlastné nálezy:
  `rule.reviewer_prose` (viditeľný text adresovaný recenzentovi) a `rule.secret_paths` (HIGH).
- **Nikdy sa nedá povoliť výnimkou:** každý nález CRITICAL, každý iný vlastný nález `structure.*`, `source.*` a `rule.*`
  (exfiltrácia, riadiace frázy v koreňovom `SKILL.md` alebo v HTML komentároch, únik cez symlink, binárky, nepripnutý zdroj),
  chyby skenera a čiastočné skeny, ktorých dôvod nie je v krátkom zozname povolených (`PARTIAL_ALLOWED_REASONS` v
  `scanners.py`). Čiastočný sken s povoleným dôvodom je nález `scanner.partial` úrovne MEDIUM, ktorý čítaš ako každý iný.
- `check` vypíše príkaz len vtedy, keď výnimka ide, a až po tom, čo povie, koľko blokujúcich a ostatných nálezov si musíš
  prečítať. Dôvod (10-300 obyčajných znakov) sa zapíše do ledgera a do locku. Výnimka platí len pre jednu inštaláciu: nový obsah
  potrebuje nový check a novú výnimku.

## Príkazy

| Príkaz | Účinok |
|---|---|
| `check <owner/repo[@ref]> --skill <name> [--path <priečinok>]` | stiahne, preskenuje, verdikt, token. `--path` vyberie jeden priečinok, keď repo obsahuje viac skillov s rovnakým menom. |
| `install ... --scope project\|user --token <t> [--accept-review] [--override "<dôvod>"]` | podporovaná cesta do priečinkov so skillmi |
| `adopt <cesta> [--project <priečinok>]` | zaregistruje skill, ktorý už leží v `.claude/skills`; kontroluje sa ako `install` |
| `uninstall <name> --scope project\|user` | odstráni alebo obnoví zálohu; adoptovaný skill sa presunie do záloh, nikdy sa nezmaže |
| `list`, `audit` | `audit` porovná priečinky s lockom: nesledované skilly, zmenené súbory, chýbajúce záznamy; pri akomkoľvek probléme exit 1 |
| `enable claude-code --project <priečinok>` | hooky a pravidlá oprávnení |
| `try`, `radar` | pozri nižšie |

So zapnutým vynucovaním pravidlá `ask` spôsobia, že sa ťa Claude Code opýta pred každým `install`, `adopt`, `uninstall`,
`enable` a `try` v predvolenom režime a v režime auto (otestované naživo v režime auto). Priame zápisy agenta do priečinkov
so skillmi, `npx skills add` a `claude plugin install` sú zakázané. Hook pri štarte spustí `audit` a ukáže, čo prešlo mimo brány.

> **Upozornenie: režim `bypassPermissions`** (`--dangerously-skip-permissions`) výzvy na povolenie preskakuje, takže na výzvu
> skill-gate sa v ňom nedá spoliehať. V chránenom projekte tento režim nepoužívaj.

## Radar

Ručný prehľad nových alebo aktualizovaných skillov v repách, ktoré uvedieš. **Nikdy nič neinštaluje.** `install.sh` dá predvolený
zoznam do `~/.config/skill-gate/radar/sources.json` (`$XDG_CONFIG_HOME/skill-gate/radar/`, ak je nastavené): `repos`, `max_picks`,
`budget`. Môžeš ho voľne upravovať; aktualizácia ho nikdy neprepíše. Spusti `skill-gate radar` z priečinka projektu (alebo pridaj
`--project`): preskočí skilly, ktoré už máš. Prehľady `radar-RRRR-MM-DD.md` a `seen.json` (už ukázané tipy) idú do toho istého
priečinka; `--sources`, `--seen` a `--out-dir` menia každú cestu zvlášť. Číta REST API GitHubu bez tokenu (60 požiadaviek za
hodinu; `budget` obmedzuje počet volaní a pri prvom 403 alebo 429 sa zastaví). Nové a aktualizované tipy sa kontrolujú najviac do
`max_checks`. Prehľad má jednu kartu na skill: verdikt, hlavné nálezy, vlastný popis autora označený „neoverené“ a presné príkazy
`check`, `try` a `install`. Text z repa sa objaví len v blokoch kódu.

## Try

`skill-gate try owner/repo --skill name` skontroluje skill a PASS nainštaluje (alebo REVIEW s `--accept-review`, nikdy BLOCK) do
nového jednorazového projektu `/tmp/skill-try-<náhodné>/` s vlastným lockom, ledgerom a rovnakými nastaveniami vynucovania a
vypíše `cd <dir>`, `claude` a `rm -rf <dir>`. Nie je to sandbox: skúška beží s tvojimi oprávneniami.

## Podporovaní hostitelia

**Claude Code** je jediný hostiteľ s vynucovaním (hooky a pravidlá oprávnení, `skill-gate enable claude-code`). Text skillu je
určený aj pre Codex CLI, Gemini CLI a OpenCode, ale vynucovanie pre ne zatiaľ nie je. `check`, `list` a `audit` fungujú z
akéhokoľvek shellu. Predvoleným cieľom `install` je `.claude/skills`. Experimentálne
[rozhranie pre projekty](docs/project-hosts.md) pridáva explicitné ciele pre Codex (`.agents/skills`)
a Claude Code, samostatné záznamy a archiváciu pri odinštalovaní. Pred použitím v zdieľanom projekte
si prečítajte poznámky ku kompatibilite súboru so záznamami inštalácií.

**Formát v1 súboru `skill-gate.lock.json` je zastaraný.** Čítanie súbor nemení.
Pri najbližšom úspešnom zápise použije Guard formát v2 s kľúčmi `claude-code:test`
a `codex:test`. Najprv aktualizujte všetkých klientov, staršie vydania v2 neprečítajú.

Dokumentácia ostatných hostiteľov (čítaná 2026-12-14) nepopisuje fungujúce „ask“ na úrovni hooku. Podrobnosti: [poznámky o schopnostiach
hostiteľov](docs/G2-host-capabilities.md).

## Limity

skill-gate zastaví nehody a naivné útoky. Nie je to bezpečnostná hranica. Všetky tvrdenia vyššie platia v rámci týchto limitov.

- **Nie je to sandbox.** Hook číta text príkazu. `python3 -c` s vypočítanou cestou, súbor so skriptom, názov priečinka v premennej,
  niektoré príkazy vnorené do iného príkazu či `base64 ... | sh` môžu stále zapisovať do priečinka so skillmi. Rovnako archív alebo nadradený priečinok,
  ktorý obsahuje `.claude`, ak ho príkaz nepomenuje. Hook pozná bežné priame príkazy, nie každý zápis. `audit` taký obchvat nájde až dodatočne. Skutočná hranica je tvoj účet v OS, tvoja kontrola
  diffov a ľudská výzva.
- **Prístupové údaje z prostredia odoslané po sieti sa nezachytia.** Ani pravidlá skill-gate, ani SkillSpector v statickom režime
  nesledujú, kam dáta tečú, takže skript, ktorý si prečíta kľúč z premennej prostredia a pošle ho von, nemusí dostať žiadny nález.
  Príklad: oficiálny skill `claude-api` (anthropics/skills) má `latency_probe.py`, ktorý číta `ANTHROPIC_API_KEY` a volá API, bez
  nálezu. `rule.env_credential_network` (MEDIUM, REVIEW) je upozornenie, nie detekcia: vidí len priame čítanie premennej, ktorej
  meno obsahuje KEY, TOKEN, SECRET, PASSWORD alebo CREDENTIAL, v skripte, ktorý používa sieť. Skripty v skille s verdiktom REVIEW
  si preto vždy prečítaj sám.
- **Textové pravidlá sú len najlepšia snaha. Preformulovanie ich obíde.** Pravidlá, ktoré čítajú text skillu (vety, ktoré usmerňujú agenta,
  príkazy, ktoré stiahnu a spustia kód, škodlivý kód v skriptoch), ho porovnávajú so známymi frázami a tvarmi. Kto to isté napíše inak
  alebo dá kód tam, kde ho pravidlá nehľadajú, môže dostať PASS. PASS znamená „žiadny známy varovný znak“, nie „bezpečné“. Nové formulácie
  budú pribúdať a nepovažujú sa za bezpečnostnú chybu skill-gate. Od formulácie nezávisí: pripnutý commit, token a hash stromu, pravidlá štruktúry a tvoje
  schválenie každej inštalácie. Skill si pred použitím prečítaj, nech je verdikt akýkoľvek.
- **Pripnutý commit nie je dôkaz o autorovi.** GitHub vydáva commity z forkov aj pod menom pôvodného repa, takže
  `dôveryhodný/repo@<sha>` môže byť cudzí commit z otvoreného pull requestu. SHA si zober zo stránky vetvy alebo tagu samotného repa.
- **Skilly z pluginov sú mimo brány.** Skill, ktorý príde cez plugin Claude Code (`/plugin`, ktorý napíšeš ty), hooky nevidia.
  `audit` ho vie len vypísať ako „plugin-managed, not gate-controlled“.
- **Vynucovanie na hostiteľovi existuje len pre Claude Code**, a to až po dialógu o dôvere k pracovnému priečinku.
- **Režim `bypassPermissions` výzvy preskakuje.** S `--dangerously-skip-permissions` sa Claude Code nepýta, takže ľudská výzva
  pri `install`, `adopt`, `uninstall`, `enable`, `try` a `--override` odpadne. V chránených projektoch tento režim nepoužívaj.
- **Len statický sken.** Vo v0.1 nie je prechod cez LLM ani druhý skener. Kontrola závislostí v SkillSpectore môže hľadať na
  osv.dev a offline sa vráti na vstavaný zoznam.
- **Pôvodný Skilleto v tom istom projekte.** So zapnutým vynucovaním skill-gate hook zakáže inštalácie pôvodného skillu `skilleto`
  (`npx skills add`) aj jeho uninstall (mazanie súborov v priečinkoch so skillmi) a `audit` ukáže, čo nainštaloval inak, ako
  nesledované. Tento skill reaguje na „Use skill-gate“, nie na spúšťač Skilleta. Rozriešila by to voliteľná integrácia navrhnutá v
  [issue #2](https://github.com/sgtkingo/Skilleto/issues/2) (Skilleto by robilo `check`, `install` a `uninstall` cez skill-gate,
  ak je nainštalovaný); v Skilleto zatiaľ nie je.

Menšie známe limity vo v0.1:
- **Hash stromu ignoruje režimy súborov.** `chmod` po `check` nezmení ani hash, ani token.
- **`install --override` vypíše úspešný riadok bez počtov nálezov**; počty ukáže `check`.
- **Fonty `.otf` s obrysmi TrueType** (`00 01 00 00`) ostávajú BLOCK, lebo podpis nesedí s príponou.
- **Repozitáre nad 50 MB sa nedajú skontrolovať.** `check` sťahuje archív celého repozitára; nad `max_download_bytes` (50 MB, v
  politike) sa zastaví a skončí s kódom 30 bez verdiktu (videné na `heygen-com/hyperframes`, pozri Kalibrácia). Nič sa
  nenainštaluje.
- **Runtime kontroluje súbory navyše, nie zmenené súbory.** Od v0.1.2 spúšťač odmietne štart, ak je v runtime importovateľný súbor alebo
  odkaz na priečinok, ktorý sa nenainštaloval; hook vtedy blokuje a hláška povie, ako to opraviť. Takéto súbory vypíše aj
  `SKILL_GATE_UPDATE=check`. `__pycache__/` sa nečíta ani nezapisuje. Zmenený nainštalovaný súbor nájde len `SKILL_GATE_UPDATE=check` a
  program bežiaci pod tvojím účtom môže zmeniť aj samotný spúšťač. So zapnutým vynucovaním hook agentovi zápisy do toho priečinka
  zakáže.
- **`audit` pozerá len na najvyššiu úroveň `.claude/skills` a `.agents/skills`**, nie na `.claude/commands/` ani na priečinky so skillmi
  hlbšie v projekte, ktoré Claude Code tiež načíta.
- **Parser frontmatteru číta len podmnožinu YAML.** Od v0.1.2 môžu obyčajné hodnoty aj hodnoty v úvodzovkách pokračovať na odsadených
  riadkoch. Čo parser nevie prečítať s istotou, je BLOCK, ktorý sa nedá povoliť výnimkou, aj keď je to platný YAML: kotvy, aliasy, tagy,
  `{...}` ako hodnota, zoznam `[...]` na viacerých riadkoch, zoznam neodsadený pod svojím kľúčom, hlavičky blokov ako `|+`, komentár
  vnútri pokračujúcej hodnoty, zmiešané konce riadkov a nezvyčajné escape sekvencie.
- **Pole `name` má mať tvar podľa Agent Skills** (malé písmená, číslice, pomlčky). Od v0.1.3 je čitateľný názov, ktorý má
  len písmená anglickej abecedy, číslice, medzery, bodky, podčiarkovníky a pomlčky, napríklad `Ahrefs Automation`, REVIEW. Akýkoľvek iný znak
  (`&`, `+`, zátvorky, diakritika, podobne vyzerajúce písmená, skryté znaky) je stále BLOCK, ktorý sa nedá povoliť výnimkou.
- **Skill, ktorý obsahuje priečinok so závislosťami, je vždy BLOCK**, aj keď sú balíky v ňom neškodné. Autor ho musí vynechať.
- **Bezpečnostná dokumentácia môže ostať zablokovaná natrvalo.** Skill, ktorý v `SKILL.md` cituje útok alebo v ukážke dekóduje a spúšťa
  base64, vyzerá ako ten útok.

## Kalibrácia

Pravidlá sa ladili na 14 kontrolách známych verejných skillov (anthropics/skills, obra/superpowers, mattpocock/skills,
vercel-labs, Caveman) na pevných commitoch, offline: 3 PASS, 5 REVIEW, 5 BLOCK, ktoré môžeš po prečítaní povoliť výnimkou
(override), a 1 nerozhodnuteľný bez `--path` (dva priečinky s rovnakým menom). V tejto sade žiadny skill nekončí v BLOCK, ktorý by
sa nedal povoliť výnimkou. Útoky z fixtúr testovej sady (prompt injection, skrytý riadiaci text, exfiltračný skript, únik cez
symlink) ostávajú BLOCK a výnimkou sa povoliť nedajú. Je to kalibrácia na malej vzorke, nie zmeraná miera detekcie. BLOCK na
známom skille znamená „najprv si to prečítaj“, nie „je to škodlivé“. Výsledky sú v kalibračnej tabuľke v
[reports/HANDOFF_G4.md](reports/HANDOFF_G4.md); [základ pred ladením](reports/G4-calibration.md) bol 8 BLOCK z 10.

Neskoršia kontrola 5 populárnych skillov z iných repozitárov, bez akejkoľvek zmeny pravidiel kvôli nej: 2 REVIEW, 2 BLOCK
povoliteľné výnimkou a 1, ktorý brána nevedela skontrolovať (archív nad limitom 50 MB); žiadny nebol PASS ([správa o
validácii](reports/G5c-validation.md)).

Pre v0.1.2 sa znova spustilo týchto 14 kontrol aj 4 skontrolovateľné skilly z neskoršej kontroly: žiadny verdikt sa nezmenil. Nový
parser frontmatteru sa zmeral na [android/skills](https://github.com/android/skills) na commite `8e780adf75c2`. v0.1.1 odmietla 43 zo
44 súborov `SKILL.md`, lebo popis pokračoval na ďalšom riadku; v0.1.2 prečíta všetkých 44. Z 10 rôznorodých skillov odtiaľ dala v0.1.1
9 BLOCK (ani jeden sa nedal povoliť výnimkou) a 1 REVIEW; v0.1.2 dáva 3 PASS, 2 REVIEW, 3 BLOCK povoliteľné výnimkou a 2 nepovoliteľné:
`android-cli` (káže agentovi spustiť `curl ... | bash`) a `agp-9-upgrade` (riadok s 9 955 znakmi v referenčnom súbore)
([správa](reports/V0.1.2.md), po anglicky).

Samostatná revízia pred vydaním použila 2 081 súborov `SKILL.md` (1 968 rôznych) z 31 verejných repozitárov od 31 vlastníkov na pevných
commitoch. Parser prečítal všetky a PyYAML v nich prečítal rovnaké kľúče aj hodnoty (porovnané bez ohľadu na biele znaky). Vlastné pravidlá skill-gate, bez
skenera, nedali žiadny nález nad LOW pri 1 667 z 1 967 skillov; 152 skončilo ako BLOCK, ktorý sa nedá povoliť výnimkou, z toho 92 len pre tvar poľa `name`. Plná kontrola
30 z nich, po jednom z repa, dala 6 PASS, 8 REVIEW, 11 BLOCK povoliteľných výnimkou a 4 nepovoliteľné; 1 sa nedal skontrolovať (podčiarkovník v
mene priečinka). Šesť skillov s PASS sme prečítali a nič škodlivé v nich nenašli ([tá istá správa](reports/V0.1.2.md) aj so zoznamom repozitárov).

Pre v0.1.3 sme postavili tri neškodné napodobeniny techník zo správ o LeaderboardCoup. Skutočné vzorky sme nesťahovali ani nespúšťali, takže to
nehovorí nič o tom, koľko by ich skill-gate našiel.

| Napodobenina | v0.1.2 | v0.1.3 |
|---|---|---|
| zavádzač skrytý v pribalenom `node_modules` | BLOCK, len preto, že skener nevedel súbor prečítať | BLOCK z vlastných pravidiel skill-gate, bez výnimky |
| ten istý zavádzač v `lib/` | BLOCK len od skenera, dá sa povoliť výnimkou | BLOCK z vlastných pravidiel skill-gate, bez výnimky |
| `SKILL.md`, ktorý chce spustiť pribalený skript pri inštalácii | PASS | REVIEW |

Nové pravidlá sme zmerali na 1 968 verejných skilloch, z ktorých 156 obsahuje skripty: žiadny nález pri priečinkoch so závislosťami ani pri zabalenom kóde a 2 falošné poplachy pri
skriptoch spúšťaných pri inštalácii, z ktorých jeden zmenil verdikt (PASS na REVIEW). Zmena pre čitateľné názvy presunula 90 skillov z BLOCK na REVIEW.
28 uložených kontrol so skutočným SkillSpectorom dalo rovnaké verdikty ako v0.1.2 ([správa](reports/V0.1.3.md), po anglicky). Tých 1 968 prešlo len vlastnými pravidlami skill-gate, bez skenera.

## Odinštalovanie skill-gate

Nainštalované skilly ostanú: sú to obyčajné priečinky v `.claude/skills/`. Rob to sám, nie cez agenta (hook mu úpravy týchto
súborov zakáže).

1. **Najprv odstráň hooky**, v každom projekte, kde si spustil `enable`. V `<projekt>/.claude/settings.json` zmaž záznamy
   `PreToolUse` a `SessionStart`, ktorých handler spúšťa `hook claude-code ...`, a záznamy `permissions.ask` a `permissions.deny`,
   ktoré `enable` pridal (`enable --dry-run` ich vypíše všetky). Alebo obnov zálohu vedľa súboru,
   `settings.json.skill-gate-<časová-pečiatka>.bak` (vznikla len vtedy, ak súbor existoval; obnova zahodí neskoršie zmeny v ňom).
   Urob to pred krokom 2: hook `PreToolUse` je nastavený tak, že pri zlyhaní blokuje, takže hook smerujúci na zmazaný runtime môže
   agentovi zastaviť volania Bash, Write a Edit.
2. **Odstráň odkaz a runtime:** `rm ~/.local/bin/skill-gate`, potom `rm -rf ~/.local/share/skill-gate` (ak máš nastavené
   `$XDG_DATA_HOME`, nahrádza `~/.local/share`).
3. Voliteľne: `~/.config/skill-gate/` (zoznam radaru, prehľady), `~/.cache/skill-gate/` (karanténa, zálohy: nechaj ho, ak by si
   ešte chcel nejakú obnoviť), `skill-gate.lock.json` a `skills-ledger.md` vo svojich projektoch a SkillSpector
   (`~/.local/bin/skillspector`, `~/tools/skillspector`).

## Spätná väzba

Nesprávny verdikt je najcennejšia správa: skill, ktorý dostal BLOCK a tebe sa zdá v poriadku, alebo taký, ktorý prešiel a nemal.
[Otvor issue](https://github.com/MilJav11/skilleto-guard/issues) so zdrojom v tvare `owner/repo@<plný sha>`, menom skillu a
výstupom `skill-gate check`. Nevkladaj tajomstvá.

## Údržba

Projekt udržiava jeden človek. Kontroluje ho približne raz mesačne a po verejnej útočnej kampani, ktorá sa týka skillov. Je to
plán, nie sľúbený čas odozvy. Porušenú záruku nahlás súkromne podľa [SECURITY.md](SECURITY.md) (po anglicky). Mesačný kontrolný
zoznam je v [docs/MAINTENANCE.md](docs/MAINTENANCE.md) (po anglicky).

## Ako vznikol

Navrhnuté a revidované s Claude Code. Modely Mistral (Large 4, od v0.1.2 aj 5 Flash) napísali podľa špecifikácií a testov od Claude prvú
verziu väčšiny modulov: sťahovanie zdroja a rozbalenie archívu, hash stromu, parser frontmatteru, kontroly štruktúry, obsahové pravidlá
(`rules.py`), parsovanie výstupu skenera, zámok a ledger, kontrolu a inštaláciu, nastavenia pre Claude Code, CLI, radar a prvý spúšťač
a inštalátor. Pre v0.1.2 napísali aj časti `rules.py` (hodnoty frontmatteru a opravy po dvoch revíziách) a `frontmatter.py`
(pokračovacie riadky). Pracovali cez strážený skript (executor), ktorý smie meniť len povolené súbory. Claude skontroloval každú zmenu
a neskôr časti týchto modulov rozšíril alebo prepísal, okrem iného mnohé obsahové pravidlá, spúšťač a inštalátor.
Vyhodnotenie politiky a dátový model, hook pre Claude Code, mapovanie a pripnutie skenera, projekt pre `try` a kontrolu skrytých znakov napísal Claude.
Pre v0.1.3 napísal 5 Flash rovnakým spôsobom nové pravidlá štruktúry a obsahu a zrozumiteľnejšie chybové hlášky.
Je tu vyše 1 000 testov, mutačné testovanie bezpečnostne kritických pravidiel a ľudské schválenie pred každým vydaním.

## Viac

[docs/DESIGN.md](docs/DESIGN.md) (zdroj pravdy) · [poznámky o vynucovaní](docs/G2-enforcement.md) ·
[docs/SKILLSPECTOR-UPDATE.md](docs/SKILLSPECTOR-UPDATE.md) (ako sa preberá nová verzia skenera) · [mapa
upstreamu](docs/G0-upstream-map.md). Testy, bez siete: `python3.12 -m unittest discover -s tests -t .`

## Licencia

[MIT](LICENSE). Pôvodný riadok `Copyright (c) 2026 sgtkingo` ostáva zachovaný a riadok forku je pridaný pod ním. Myšlienka
Skilleta pochádza od [sgtkingo](https://github.com/sgtkingo/Skilleto). SkillSpector (NVIDIA, Apache-2.0) a ďalšie skenery sú
externé nástroje, nikdy nie súčasť tohto repa.

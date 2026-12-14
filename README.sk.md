# skilleto-guard

**Jedna bezpečná cesta, ako dostať nové skilly do AI agenta.** Príkaz `skill-gate` stiahne skill do karantény, preskenuje
ho, použije pevnú politiku a nainštaluje ho až po tvojom schválení; hooky (Claude Code) zabránia agentovi ísť inou cestou.
Úsudok je v krátkom `SKILL.md`, vynucovanie v kóde a testoch.

> **Autorstvo.** Toto je hard fork projektu [**Skilleto**](https://github.com/sgtkingo/Skilleto) od **sgtkingo** (MIT,
> v0.4.0). Myšlienka je ich: agent sa má najprv opýtať *„potrebujem vôbec ďalší skill?“* a inštalovať len to, čo prináša
> skutočnú hodnotu. Prečítaj si ich [vízia projektu](https://github.com/sgtkingo/Skilleto/blob/main/docs/PROJECT.md).
> Fork túto myšlienku drží a pridáva deterministickú bránu, vynucovanie na úrovni hostiteľa, radar a testy. Nahrádza
> inštalátor a PoC skill z upstreamu.
> Anglická verzia: [README.md](README.md).

Stav: **v0.1, skorá verzia.** Prv než sa na to spoľahneš, prečítaj [Limity](#limity).

## Rýchly štart

Potrebuješ `python3.12` (3.12 alebo novší), `git`, [`uv`](https://docs.astral.sh/uv/) (pre skener), `curl` alebo `wget`,
`tar`, `sha256sum` alebo `shasum` a Linux, macOS alebo WSL. Natívna verzia pre Windows neexistuje. Vyvíjalo sa a testovalo na WSL2; macOS nie je testovaný.

**1. Nainštaluj skill-gate.** Stiahni `install.sh` a `SHA256SUMS` z
[najnovšieho vydania](https://github.com/MilJav11/skilleto-guard/releases), over kontrolný súčet, **prečítaj si skript**
a potom ho spusti:

```sh
sha256sum -c SHA256SUMS    # macOS: shasum -a 256 -c SHA256SUMS
less install.sh
sh install.sh
```

Nepúšťaj ho cez `curl` do `sh`: samotná brána takýto vzor označuje. Skript nainštaluje runtime do
`~/.local/share/skill-gate/` a vytvorí odkaz `~/.local/bin/skill-gate`. Lokálne zmenenú inštaláciu sám nikdy neprepíše.

| Premenná | Účinok |
|---|---|
| `SKILL_GATE_UPDATE=1` | aktualizuje existujúcu inštaláciu; `check` len oznámi stav |
| `SKILL_GATE_FORCE=1` | prepíše zmenenú inštaláciu, po zálohe |
| `SKILL_GATE_COMMIT=<40-znakový sha>` | nainštaluje tento commit namiesto toho, ktorý je pripnutý v skripte |
| `SKILL_GATE_SOURCE=<priečinok>` | inštaluje z lokálneho checkoutu, bez sťahovania |

**2. Nainštaluj skener SkillSpector z gitu na pripnutom commite.** skill-gate volá
[NVIDIA SkillSpector](https://github.com/NVIDIA/SkillSpector) (Apache-2.0) ako externý nástroj a odmietne inú verziu.
Bez neho každý `check` skončí ako BLOCK.

> **SkillSpector nikdy neinštaluj z PyPI** (`pip install skillspector`, `uv tool install skillspector`, ...). Balík na
> PyPI je neoficiálna kópia s potvrdeným škodlivým kódom ([OSV MAL-2026-6561](https://osv.dev/vulnerability/MAL-2026-6561)).

Klonuj mimo akéhokoľvek projektu a v klone nespúšťaj session agenta:

```sh
git clone --no-checkout https://github.com/NVIDIA/SkillSpector.git ~/tools/skillspector
git -C ~/tools/skillspector checkout --detach 9af01233e8f77a83c230829787e243e56d5c24e7
git -C ~/tools/skillspector describe --tags --exact-match
```

Posledný príkaz musí vypísať `v2.13.9`. Prečítaj si `pyproject.toml` a `Makefile` a potom:

```sh
cd ~/tools/skillspector && uv sync --frozen --no-dev --python 3.12
ln -s ~/tools/skillspector/.venv/bin/skillspector ~/.local/bin/skillspector
skillspector --version
```

**3. Zapni vynucovanie v projekte** (Claude Code). Príkaz zlúči hooky a pravidlá oprávnení do
`<projekt>/.claude/settings.json` a ponechá zálohu. `--dry-run` ich len vypíše.

```sh
skill-gate enable claude-code --project ~/my-project
```

Príkaz hooku je absolútna cesta k runtime, ktorý spustil `enable`, preto ho spusti na každom stroji zvlášť. Claude Code
spúšťa hooky až po tom, čo potvrdíš dialóg o dôvere k pracovnému priečinku.

**4. Prvý check.** `check` nič nezapisuje do priečinkov so skillmi. Funguje akýkoľvek verejný skill z GitHubu; tento je
len príklad:

```sh
skill-gate check mattpocock/skills --skill grill-me
```

Vypíše verdikt, nálezy zoskupené podľa správania a token. Návratový kód: 0 PASS, 10 REVIEW, 20 BLOCK, 30 brána nemohla skončiť
(sieť, zlý zdroj). Chýbajúci alebo nesprávny skener je BLOCK, nikdy nie pass. Ak sa ti výsledok páči, nainštaluj ho z priečinka projektu:

```sh
skill-gate install mattpocock/skills --skill grill-me --scope project --token sg1-<token z checku>
```

**5. Voliteľné: text s úsudkom.** `skills/skilleto-guard/` je krátky skill, ktorý agentovi hovorí, *kedy* hľadať skill a
že smie použiť len túto cestu. CLI a hooky fungujú aj bez neho. Skopíruj ho sám (hook agentovi zakáže kopírovať do
priečinkov so skillmi) a potom ho zaregistruj; na vlastnom texte vyjde REVIEW (dve poznámky skenera úrovne MEDIUM:
prečítaj si ich):

```sh
git clone --branch v0.1.0 --depth 1 https://github.com/MilJav11/skilleto-guard.git ~/tools/skilleto-guard
mkdir -p ~/my-project/.claude/skills && cp -r ~/tools/skilleto-guard/skills/skilleto-guard ~/my-project/.claude/skills/
skill-gate adopt ~/my-project/.claude/skills/skilleto-guard --project ~/my-project
```

Spusti príkaz `adopt`, ktorý sa vypíše, s `--token ... --accept-review`. Potom povedz agentovi *„Use skill-gate“*.

## Ako to funguje

```
check  ->  PASS / REVIEW / BLOCK  ->  tvoje schválenie  ->  install
```

1. **Pripnutie.** Len zdroje z GitHubu. Vetva alebo tag sa preloží na plný SHA commitu.
2. **Karanténa.** Skill sa stiahne do `~/.cache/skill-gate/quarantine/`, mimo všetkých priečinkov so skillmi, takže ho
   žiadny agent nenačíta. Archívy sa rozbaľujú prísnym filtrom.
3. **Kontroly.** Štruktúra (limity súborov, žiadny únik cez symlink, žiadne binárky okrem pasívnych fontov a obrázkov),
   vlastné pravidlá skill-gate (`curl | sh`, cesty k tajomstvám, hooky vo frontmatteri, text mierený na recenzenta ako
   „verified safe“) a potom SkillSpector v statickom režime (`--no-llm`: bez volania LLM, bez API kľúča).
4. **Token.** Je viazaný na SHA a hash stromu. `install` stiahne obsah znova a odmietne ho, ak sa niečo zmenilo.
5. **Inštalácia.** Kópia do `.claude/skills/`, zápis `skill-gate.lock.json` a `skills-ledger.md`. Zálohy idú do
   `~/.cache/skill-gate/backups/`.

| Verdikt | Význam | Ďalší krok |
|---|---|---|
| **PASS** | žiadny nález nad LOW. Znamená „žiadne známe červené vlajky“, **nikdy nie „bezpečné“**. | `install` |
| **REVIEW** | nálezy, ktoré musíš prečítať (sieťové skripty, hooky vo frontmatteri, poznámky MEDIUM alebo HIGH). | `install ... --accept-review` až po prečítaní |
| **BLOCK** | nález CRITICAL, nález HIGH v nebezpečnej kategórii, nepripnutý zdroj alebo chyba skenera. | bez inštalácie; pozri override nižšie |

Brána zlyháva bezpečne: chyba skenera, čiastočný sken mimo krátkeho zoznamu povolených dôvodov alebo neznáme pravidlo
skenera na úrovni HIGH je BLOCK, nikdy PASS.

### Override vlastníka

Statické skenovanie je pri legitímnych skilloch hlučné, preto môžeš BLOCK vedome prijať. Môžeš len ty: agentovi je
povedané, aby to nikdy nenavrhoval, a pri zapnutom vynucovaní Claude Code príkaz s `--override` vždy vyvolá výzvu na povolenie, ktorá to hovorí.

```sh
skill-gate install owner/repo --skill name --scope project --token sg1-<token> --override "prečo to prijímaš"
```

- **Dá sa prebiť:** nálezy SkillSpectoru najviac HIGH, `scanner.obfuscated_text` a dva vlastné nálezy:
  `rule.reviewer_prose` (viditeľný text mierený na recenzenta) a `rule.secret_paths` (HIGH).
- **Nikdy sa nedá prebiť:** každý nález CRITICAL, každý iný vlastný nález `structure.*`, `source.*` a `rule.*`
  (exfiltrácia, riadiace frázy v koreňovom `SKILL.md` alebo v HTML komentároch, únik cez symlink, binárky, nepripnutý
  zdroj) a chyby skenera alebo čiastočné skeny.
- `check` vypíše príkaz len vtedy, keď override ide, a najprv povie, koľko blokujúcich a ostatných nálezov si musíš
  prečítať. Dôvod (10-300 obyčajných znakov) sa zapíše do ledgera a do locku. Override platí len pre jednu inštaláciu:
  nový obsah potrebuje nový check a nový override.

## Príkazy

| Príkaz | Účinok |
|---|---|
| `check <owner/repo[@ref]> --skill <name> [--path <priečinok>]` | stiahne, preskenuje, verdikt, token. `--path` vyberie jeden priečinok, keď repo obsahuje viac skillov s rovnakým menom. |
| `install ... --scope project\|user --token <t> [--accept-review] [--override "<dôvod>"]` | jediná cesta do priečinkov so skillmi |
| `adopt <cesta> [--project <priečinok>]` | zaregistruje skill, ktorý už leží v `.claude/skills`; kontroluje sa ako `install` |
| `uninstall <name> --scope project\|user` | odstráni alebo obnoví zálohu; adoptovaný skill sa presunie do záloh, nikdy sa nezmaže |
| `list`, `audit` | `audit` porovná priečinky s lockom: nesledované skilly, zmenené súbory, chýbajúce záznamy; pri akomkoľvek probléme exit 1 |
| `try`, `radar` | pozri nižšie |
| `enable claude-code --project <priečinok>` | hooky a pravidlá oprávnení |

So zapnutým vynucovaním sa ťa Claude Code opýta pred každým `install`, `adopt`, `uninstall`, `enable` a `try`, v každom
režime oprávnení. Priame zápisy do priečinkov so skillmi, `npx skills add` a `claude plugin install` sú zakázané. Hook pri
štarte spustí `audit` a ukáže, čo prešlo mimo brány.

## Radar

Ručný prehľad nových alebo aktualizovaných skillov v repách, ktoré uvedieš. **Nikdy nič neinštaluje.** `install.sh` dá
predvolený zoznam do `~/.config/skill-gate/radar/sources.json` (`$XDG_CONFIG_HOME/skill-gate/radar/`, ak je nastavené):
`repos` ako `owner/repo`, `max_picks`, `budget`. Môžeš ho voľne upravovať; aktualizácia ho nikdy neprepíše. Radar spusti
z priečinka projektu (alebo pridaj `--project`): preskočí skilly, ktoré už máš.

```sh
skill-gate radar
```

Prehľady `radar-RRRR-MM-DD.md` a `seen.json` (už ukázané tipy) idú do toho istého priečinka. `--sources`, `--seen` a
`--out-dir` menia každú cestu zvlášť.

Číta REST API GitHubu bez tokenu (60 požiadaviek za hodinu; rozpočet v `sources.json` obmedzuje počet volaní a pri
prvom 403 alebo 429 sa zastaví). Aktualizácie a nové tipy sa kontrolujú najviac do `max_checks` a `radar-RRRR-MM-DD.md`
má jednu kartu na skill: verdikt, hlavné nálezy, vlastný popis autora označený „neoverené“ a presné príkazy `check`,
`try` a `install`. Text z repa sa objaví len v blokoch kódu.

## Try

`skill-gate try owner/repo --skill name` skontroluje skill a PASS nainštaluje (alebo REVIEW s `--accept-review`, nikdy
BLOCK) do nového jednorazového projektu `/tmp/skill-try-<náhodné>/` s vlastným lockom, ledgerom a rovnakými nastaveniami
vynucovania. Vypíše `cd <dir>`, `claude` a `rm -rf <dir>`, takže skill vyskúšaš bez zásahu do skutočných priečinkov. Nie
je to sandbox: skúšobná session beží s tvojimi oprávneniami.

## Podporovaní hostitelia

| Hostiteľ | Text skillu | Vynucovanie |
|---|---|---|
| **Claude Code** | áno | **áno**: hooky a pravidlá oprávnení, `skill-gate enable claude-code` |
| Codex CLI | áno | zatiaľ nie |
| Gemini CLI | áno | zatiaľ nie |
| OpenCode | áno | zatiaľ nie |

CLI je nezávislé od nástroja a `check`, `list` a `audit` fungujú z akéhokoľvek shellu, ale vo v0.1 `install` zapisuje
len do `.claude/skills`. Codex a Gemini CLI čítajú namiesto toho `.agents/skills`; OpenCode číta oba. Dokumentáciu
ostatných nástrojov sme skontrolovali 2026-12-14: žiadny nedokumentuje fungujúce „ask“ na úrovni hooku, takže adaptér
tam by sa musel spoliehať na ich vlastné pravidlá alebo systém oprávnení. Podrobnosti a zdroje:
[docs/G2-host-capabilities.md](docs/G2-host-capabilities.md).

## Limity

skill-gate zastaví nehody a naivné útoky. Nie je to bezpečnostná hranica.

- **Nie je to sandbox.** Hook číta text príkazu. `python3 -c` s vypočítanou cestou, `eval` alebo `base64 ... | sh` môžu
  stále zapisovať do priečinka so skillmi. `audit` taký obchvat nájde až dodatočne. Skutočná hranica je tvoj účet v OS,
  tvoja kontrola diffov a ľudská výzva.
- **Skilly z pluginov sú mimo brány.** Skill, ktorý príde cez plugin Claude Code (`/plugin`, ktorý napíšeš ty), hooky
  nevidia. `audit` ho vie len vypísať ako „plugin-managed, not gate-controlled“.
- **Čo skill-gate nezachytí: prístupové údaje z prostredia odoslané po sieti.** Ani pravidlá skill-gate, ani SkillSpector
  v statickom režime nesledujú, kam dáta tečú. Skript, ktorý si prečíta kľúč z premennej prostredia a pošle ho po sieti,
  preto nemusí dostať žiadny nález. Príklad: oficiálny skill `claude-api` (anthropics/skills) obsahuje
  `shared/latency-optimization/latency_probe.py`, ktorý číta `ANTHROPIC_API_KEY` a volá API, a nedostane žiadny nález.
  Pravidlo `rule.env_credential_network` (MEDIUM, REVIEW) je len upozornenie, nie detekcia. Zachytí iba priame čítanie
  premennej, ktorej meno obsahuje KEY, TOKEN, SECRET, PASSWORD alebo CREDENTIAL, a to len v skripte, ktorý používa sieť.
  Meno uložené v premennej nezachytí. Skripty v skille s verdiktom REVIEW si preto vždy prečítaj sám.
- **Hash stromu ignoruje režimy súborov.** `chmod` po `check` nezmení ani hash, ani token.
- **Vynucovanie na hostiteľovi existuje len pre Claude Code**, a to až po dialógu o dôvere k pracovnému priečinku.
- **Len statický sken.** Vo v0.1 nie je prechod cez LLM ani druhý skener. Kontrola závislostí v SkillSpectore môže
  hľadať na osv.dev a offline sa vráti na vstavaný zoznam.
- **`install --override` vypíše úspešný riadok bez počtov nálezov**; počty ukáže `check`.
- **Fonty `.otf` s obrysmi TrueType** (`00 01 00 00`) ostávajú BLOCK, lebo podpis nesedí s príponou.
- **Repozitáre nad 50 MB sa nedajú skontrolovať.** `check` sťahuje archív celého repozitára a limit je
  `max_download_bytes` (50 MB) v politike. Väčší archív zastaví sťahovanie a `check` skončí s kódom 30 bez verdiktu
  (videné v G5c na `heygen-com/hyperframes`). Nič sa nenainštaluje.
- **Bytecode cache Pythonu v runtime sa nekontroluje.** Beh skill-gate zapisuje `__pycache__/` vedľa svojich modulov
  v `~/.local/share/skill-gate/`. Manifest inštalácie pokrýva iba súbory `.py`, takže `SKILL_GATE_UPDATE=check` by
  podstrčený `.pyc` nezbadal. So zapnutým vynucovaním hook agentovi zápisy do toho priečinka zakáže.
- **Pôvodný Skilleto v tom istom projekte.** Ak je pôvodný skill `skilleto` nainštalovaný v projekte so zapnutým
  vynucovaním skill-gate, hook zakáže jeho inštalácie (`npx skills add`) aj jeho uninstall (mazanie súborov v
  priečinkoch so skillmi) a skilly, ktoré nainštaloval inak, `audit` ukáže ako nesledované. Tento skill reaguje na
  „Use skill-gate“, takže nezdieľa spúšťač Skilleta. Rieši to navrhnutá voliteľná integrácia, v ktorej Skilleto
  robí `check`, `install` a `uninstall` cez skill-gate, ak je nainštalovaný; v Skilleto zatiaľ nie je.
- **Len Linux, macOS a WSL.** Vyžaduje sa Python 3.12. Samotný skill-gate používa iba štandardnú knižnicu.

## Kalibrácia

Pravidlá sa ladili na 14 kontrolách známych verejných skillov (anthropics/skills, obra/superpowers, mattpocock/skills,
vercel-labs, Caveman) na pevných commitoch, offline. Výsledok: 3 PASS, 5 REVIEW, 5 BLOCK, ktoré môžeš po prečítaní
prebiť, a 1 nerozhodnuteľný bez `--path` (dva priečinky s rovnakým menom). Žiadny dôveryhodný skill nekončí v BLOCK,
ktorý by sa nedal prebiť. Útoky z fixtúr testovej sady (prompt injection, skrytý riadiaci text, exfiltračný skript,
únik cez symlink) ostávajú BLOCK a prebiť sa nedajú. Je to kalibrácia na malej vzorke, nie zmeraná miera detekcie. BLOCK
na známom skille znamená „najprv si to prečítaj“, nie „je to škodlivé“. Všetkých 14 výsledkov je v tabuľke „Status after G4h“ v
[reports/HANDOFF_G4.md](reports/HANDOFF_G4.md); [reports/G4-calibration.md](reports/G4-calibration.md) je základ pred ladením (8 z 10 BLOCK).

Neskoršia kontrola 5 populárnych skillov z iných repozitárov, bez akejkoľvek zmeny pravidiel kvôli nej: 2 REVIEW, 2 BLOCK,
ktoré môžeš po prečítaní prebiť, a 1, ktorý brána nevedela skontrolovať, lebo archív jeho repozitára presahuje limit
sťahovania 50 MB; žiadny nebol PASS. Podrobnosti: [reports/G5c-validation.md](reports/G5c-validation.md).

## Viac

[docs/DESIGN.md](docs/DESIGN.md) (zdroj pravdy) · [docs/G2-enforcement.md](docs/G2-enforcement.md) ·
[docs/SKILLSPECTOR-UPDATE.md](docs/SKILLSPECTOR-UPDATE.md) (ako sa preberá nová verzia skenera) ·
[docs/G0-upstream-map.md](docs/G0-upstream-map.md) (čo sa z upstreamu ponechalo, zmenilo a zahodilo).
Testy, bez siete: `python3.12 -m unittest discover -s tests -t .`

## Licencia a autorstvo

[MIT](LICENSE). Pôvodný copyright `Copyright (c) 2026 sgtkingo` ostáva zachovaný a riadok forku je pridaný pod ním.
Skilleto a jeho myšlienka patria [sgtkingo](https://github.com/sgtkingo/Skilleto). SkillSpector (NVIDIA, Apache-2.0) a
ďalšie skenery sú externé nástroje, nikdy nie súčasť tohto repa.

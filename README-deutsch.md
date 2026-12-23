[Français](README.md) | [English](README-english.md) | **Deutsch**

# rust-vex-agent

> Ist Ihr Rust-Projekt wirklich von dieser Sicherheitsmeldung betroffen?

**Status: gerade erst begonnen. Noch nichts Benutzbares.**

`cargo audit` meldet Ihnen, dass eine Abhängigkeit eine bekannte Schwachstelle hat. Es sagt Ihnen
nicht, ob Ihr Projekt den verwundbaren Code tatsächlich verwendet. Das muss jemand von Hand prüfen.

`rust-vex-agent` soll diese erste Prüfung übernehmen. Zu einer Sicherheitsmeldung von
[RustSec](https://rustsec.org) wird es die Meldung lesen, den Quellcode des Projekts durchsuchen und
ein Urteil vorschlagen (*betroffen*, *nicht betroffen* oder *zu prüfen*), mit Datei und Zeile als
Beleg. Ein Mensch gibt es frei, und das Ergebnis wird als
[OpenVEX](https://github.com/openvex/spec) exportiert.

## Grundsätze

- **Belege oder nichts.** Jede zitierte Zeile wird von gewöhnlichem Code überprüft, nicht vom Modell.
- **Zweifel ist eine Antwort.** Im Zweifelsfall bittet der Agent um eine Prüfung, statt das Projekt
  für nicht betroffen zu erklären.
- **An einfachen Vergleichsmethoden gemessen.** Eine einfache Suche und ein einzelner Modellaufruf
  werden an denselben von Hand gelabelten Fällen gemessen. Wenn der Agent seine Kosten nicht wert ist,
  werden die Ergebnisse das zeigen.
- **Modelle mit offenen Gewichten**, damit der Code Ihre Infrastruktur nicht verlassen muss.
- **Nur Lesezugriff.** Analysierte Projekte werden niemals kompiliert oder ausgeführt.

## Fahrplan

| Phase | Inhalt | Status |
|---|---|---|
| 0 | Labeling-Regeln und erste Fälle | in Arbeit |
| 1 | Werkzeuge zum Lesen des Codes, einfache Suche und Auswertungscode | offen |
| 2a | Einzelner Modellaufruf | offen |
| 2b | LangGraph-Agent, menschliche Prüfung auf der Kommandozeile | offen |
| 3 | 30 Fälle, Vergleich der Methoden und Modelle | offen |
| 4 | Ergebnisbericht | offen |
| 5 | Oberfläche für die menschliche Prüfung und Demo | offen |

## Lizenz

[MIT](LICENSE)

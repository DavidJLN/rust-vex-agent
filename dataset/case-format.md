# Format d'un cas

Un cas = un projet à un commit précis + un avis RustSec + un verdict et ses preuves. Chaque cas est un
fichier TOML dans `cases/`, nommé `<projet>-<avis>.toml`, par exemple
`projet-rustsec-2022-0013.toml`. Le sens des verdicts est dans [labeling-rules.md](labeling-rules.md).

## Exemple

Le projet est inventé, l'avis est réel.

```toml
split = "dev"

[project]
repository = "https://github.com/exemple/projet"
commit = "0123456789abcdef0123456789abcdef01234567"

[advisory]
id = "RUSTSEC-2022-0013"
package = "regex"
version = "1.5.4"

[analysis]
vulnerable_items = ["regex::Regex::new", "regex::RegexBuilder", "regex::RegexSet"]
items_source = "text"
conditions = ["L'expression vient d'une source non fiable"]

[label]
verdict = "affected"
reason = "Le motif reçu par HTTP est compilé sans contrôle."
action = "Passer à regex >= 1.5.5"

[[label.evidence]]
path = "src/recherche.rs"
line = 42
contains = "Regex::new"
note = "Compile le motif de la requête"

[review]
prepared_by = "assistant"
validated_on = 2026-12-23
```

## Champs

| Champ | Obligatoire | Contenu |
|---|---|---|
| `split` | oui | `dev` (réglage) ou `test` (mesure). Un cas `test` ne sert jamais à régler un prompt |
| **`[project]`** | | |
| `repository` | oui | adresse du dépôt public |
| `commit` | oui | SHA complet (40 caractères) : une branche ou un tag peut changer |
| **`[advisory]`** | | |
| `id` | oui | identifiant RustSec |
| `package` | oui | crate vulnérable |
| `version` | oui | version utilisée, lue dans `Cargo.lock` |
| **`[analysis]`** | | |
| `vulnerable_items` | oui | fonctions, types ou options vulnérables, avec leur chemin complet |
| `items_source` | oui | `functions` si l'avis les liste dans `[affected.functions]`, `text` si on les a déduits de son texte |
| `conditions` | oui | conditions posées par l'avis, liste vide s'il n'y en a pas |
| **`[label]`** | | |
| `verdict` | oui | `affected`, `not_affected` ou `needs_review` |
| `reason` | oui | l'explication en une ou deux phrases ; pour `needs_review`, la raison du doute |
| `action` | si `affected` | l'action conseillée, souvent la version corrigée |
| `justification` | si `not_affected` | une des justifications OpenVEX listées dans les règles |
| `searched` | si `not_affected` | liste de ce qui a été cherché, et où |
| `features` | si besoin | features optionnelles dont dépend l'exposition |
| **`[[label.evidence]]`** | au moins une si `affected` | conseillée pour les autres verdicts dès qu'une ligne appuie la réponse |
| `path` | oui | chemin depuis la racine du dépôt |
| `line` | oui | numéro de ligne, à partir de 1 |
| `contains` | oui | court texte présent sur cette ligne |
| `note` | oui | ce que la ligne montre |
| **`[review]`** | | |
| `prepared_by` | oui | `human` ou `assistant` |
| `validated_on` | après validation | date à laquelle l'utilisateur a validé le cas |

`pytest` vérifie toutes les fiches de `cases/` (code : `src/rust_vex_agent/evaluation/cases.py`). Un
champ inconnu, ou sans objet pour le verdict, est refusé : une faute de frappe ne passe pas inaperçue.

## Pourquoi ces choix

- **`contains`** permet de vérifier par du code que la ligne citée contient bien ce qui est annoncé.
  On n'y met qu'un repère, comme un nom de fonction : le code des projets n'est pas recopié
  (licences).
- **`items_source`** permet de séparer les résultats de la recherche simple, qui s'appuie sur
  `[affected.functions]`, selon que l'avis remplit ou non ce champ.
- **`[review]`** garde la trace de l'aide d'un assistant IA, que la méthode publiée doit mentionner.
  Un cas sans `validated_on` n'entre pas dans les mesures.
- L'agent et les références ne reçoivent que le projet et l'avis. `[analysis]`, `[label]` et
  `[review]` contiennent la réponse : ils ne servent qu'à l'évaluation.

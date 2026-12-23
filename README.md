**Français** | [English](README-english.md) | [Deutsch](README-deutsch.md)

# rust-vex-agent

> Votre projet Rust est-il vraiment concerné par cet avis de sécurité ?

**État : tout juste commencé. Rien d'utilisable pour l'instant.**

`cargo audit` vous dit qu'une dépendance a une vulnérabilité connue. Il ne vous dit pas si votre
projet utilise réellement le code vulnérable. Quelqu'un doit le vérifier à la main.

`rust-vex-agent` vise à faire ce premier tri. Pour un avis [RustSec](https://rustsec.org), il lira
l'avis, cherchera dans le code source du projet et proposera un verdict (*affecté*, *non affecté* ou
*à vérifier*) avec le fichier et la ligne qui le justifient. Un humain le valide, puis le résultat
est exporté au format [OpenVEX](https://github.com/openvex/spec).

## Principes

- **Des preuves, sinon rien.** Chaque ligne citée est vérifiée par du code ordinaire, pas par le
  modèle.
- **Le doute est une réponse.** En cas d'incertitude, l'agent demande une relecture au lieu de
  déclarer le projet non affecté.
- **Mesuré face à des références simples.** Une recherche simple et un appel unique au modèle sont
  évalués sur les mêmes cas étiquetés à la main. Si l'agent ne vaut pas son coût, les résultats le
  diront.
- **Modèles à poids ouverts**, pour que le code n'ait pas à quitter votre infrastructure.
- **Lecture seule.** Les projets analysés ne sont jamais compilés ni exécutés.

## Feuille de route

| Phase | Contenu | État |
|---|---|---|
| 0 | Règles d'étiquetage et premiers cas | en cours |
| 1 | Outils de lecture du code, recherche simple et code de mesure | à faire |
| 2a | Appel unique au modèle | à faire |
| 2b | Agent LangGraph, validation humaine en ligne de commande | à faire |
| 3 | 30 cas, comparaison des méthodes et des modèles | à faire |
| 4 | Article de résultats | à faire |
| 5 | Interface de validation humaine et démo | à faire |

## Licence

[MIT](LICENSE)

# Règles d'étiquetage

Comment décider du verdict d'un cas. Ces règles s'appliquent **avant** de voir la réponse d'un modèle,
et de la même façon à tous les cas. Si un cas oblige à en changer une, on la corrige ici, puis on
revoit les cas déjà étiquetés.

L'exemple qui sert partout est l'avis
[RUSTSEC-2022-0013](https://rustsec.org/advisories/RUSTSEC-2022-0013.html) : avant la version 1.5.5 de
`regex`, une expression régulière malveillante peut prendre un temps très long à analyser. L'avis
précise que le danger n'existe que si **l'expression elle-même** vient d'une source non fiable.
Chercher dans un texte non fiable avec une expression fiable ne pose pas de problème.

Les extraits de code sont inventés pour illustrer les règles.

## Quels cas choisir

**Le projet**

- dépôt public, étudié à un commit précis, avec un `Cargo.lock` versionné ;
- la crate vulnérable est une dépendance **directe** ;
- la version dans `Cargo.lock` est touchée par l'avis : sinon, comparer les versions suffit à
  répondre, et le cas ne mesure rien d'intéressant.

**L'avis**

- la faille est publiée et corrigée ;
- sont exclus les avis `unmaintained` et `notice` (champ `informational`), qui ne décrivent pas une
  faille à chercher dans le code, et les avis retirés (champ `withdrawn`).

Si le projet est **encore exposé dans sa version actuelle**, on ne publie pas le cas : on prévient
d'abord les mainteneurs.

## Avant de lire le code : la version

Si la version de `Cargo.lock` n'est pas touchée par l'avis, le verdict est `not_affected`. Sinon, on
répond aux trois questions suivantes, dans l'ordre.

## 1. Le code livré utilise-t-il l'élément vulnérable ?

- **Élément vulnérable** : la fonction, le type ou l'option visés par l'avis. L'avis les liste parfois
  dans `[affected.functions]`, mais ce champ est optionnel. Quand il manque, comme ici, on les déduit
  du texte et on les note dans le cas. Pour `regex`, c'est tout ce qui analyse une expression :
  `Regex::new`, mais aussi `RegexBuilder` ou `RegexSet`.
- **Code livré** : ce qui part chez les utilisateurs. On exclut `tests/`, `benches/`, `examples/` et
  les blocs `#[cfg(test)]`.
- Avoir la crate dans `Cargo.toml` ne suffit pas : il faut une utilisation.

Aucune utilisation dans le code livré : `not_affected`. Sinon, question 2.

## 2. Quelles conditions l'avis pose-t-il ?

Ce sont les circonstances nécessaires pour déclencher la faille : entrée non fiable, plateforme,
option activée, etc. On les note dans le cas. Si l'avis n'en pose aucune, l'utilisation suffit :
`affected`. Sinon, question 3.

## 3. Le code montre-t-il que ces conditions sont réunies ?

- Le code montre qu'elles sont **réunies** : `affected`.
- Le code montre qu'au moins une est **fausse** : `not_affected`.
- Le code ne permet pas de trancher, parce que la réponse dépend du déploiement ou de l'usage :
  `needs_review`.

**Ne pas avoir trouvé de preuve ne suffit jamais pour conclure `not_affected`.**

S'il y a plusieurs utilisations, une seule qui remplit les conditions suffit pour `affected`. Pour
`not_affected`, il faut les avoir toutes écartées.

### Quand une source est-elle « non fiable » ?

Beaucoup d'avis posent cette condition. On regarde qui peut choisir la donnée :

| Origine de la donnée | Condition | Pourquoi |
|---|---|---|
| Reçue par le réseau, même d'un utilisateur authentifié | réunie | avoir un compte ne rend pas digne de confiance |
| Réglage réservé à l'administrateur (configuration, page d'administration) | impossible à trancher : `needs_review` | le code ne dit pas à qui cet accès est confié |
| Écrite en dur dans le code | fausse | seuls les développeurs du projet la choisissent |

## Les features Cargo

Une feature est une option de compilation : le même projet, au même commit, peut être exposé ou non
selon celles qui sont activées. On répond donc aux trois questions pour le code actif par défaut,
puis pour celui des features optionnelles.

| Où le projet est exposé | Verdict |
|---|---|
| Avec les features par défaut | `affected` |
| Seulement avec une feature optionnelle | `needs_review`, en notant laquelle |
| Avec aucune feature | `not_affected` |

Le code ne dit pas qui active une feature optionnelle. Conclure `not_affected` serait faux pour ceux
qui l'activent.

## Exemples

| Ce qu'on lit dans le code | Verdict | Pourquoi |
|---|---|---|
| `Regex::new(&requete.motif)`, où le motif vient d'une requête HTTP | `affected` | la source non fiable est visible |
| `Regex::new(r"^\d+$")` partout | `not_affected` | le motif est écrit en dur, personne ne peut le modifier |
| `Regex::new(&config.motif)`, lu dans un fichier de configuration | `needs_review` | le code ne dit pas qui peut écrire ce fichier |
| `Regex::new` seulement dans `tests/` | `not_affected` | le code livré n'est pas touché |

## Cas particulier : les bibliothèques

Une bibliothèque ne sait pas ce que ses utilisateurs lui passeront :

```rust
pub fn chercher(motif: &str) -> Result<Regex, regex::Error> {
    Regex::new(motif)
}
```

Quand la condition dépend de l'appelant, le verdict est `needs_review`. Si la documentation du projet
dit que des motifs non fiables sont acceptés, c'est `affected`, et cette documentation fait partie
des preuves.

## Ce qu'il faut noter avec le verdict

- **`affected`** : au moins une preuve (`chemin:ligne`) et l'action conseillée, souvent la version
  corrigée.
- **`not_affected`** : ce qui a été cherché, et une justification OpenVEX (tableau ci-dessous).
- **`needs_review`** : la raison du doute, c'est-à-dire la question à laquelle le code ne répond pas.

| Situation | Justification OpenVEX |
|---|---|
| La crate n'est pas dans le produit livré (seulement dans `[dev-dependencies]`, par exemple) | `component_not_present` |
| La version utilisée n'est pas touchée, ou le code vulnérable n'est pas compilé | `vulnerable_code_not_present` |
| La crate est livrée, mais le code livré n'utilise pas l'élément vulnérable | `vulnerable_code_not_in_execute_path` |
| L'élément est utilisé, mais un attaquant ne contrôle pas ce qu'il reçoit (motif écrit en dur) | `vulnerable_code_cannot_be_controlled_by_adversary` |
| L'élément est utilisé, mais d'une façon que l'avis déclare sans danger : la faille ne se produit jamais, quoi qu'envoie un attaquant | `vulnerable_code_cannot_be_controlled_by_adversary` (la plus proche, faute de justification exacte) |
| Le projet contient une protection qui empêche complètement l'exploitation | `inline_mitigations_already_exist` |

Les définitions exactes sont dans la
[spécification OpenVEX](https://github.com/openvex/spec/blob/main/OPENVEX-SPEC.md#status-justifications).

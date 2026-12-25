# Tirage des cas `test`

Comment choisir les cas de mesure. Cette règle est écrite **avant** de chercher le moindre cas : on ne
peut donc pas garder ceux qui arrangent une méthode. Les 10 cas `dev`, eux, ont été choisis à la main.

On fige une liste ordonnée de **30 cas** : 20 titulaires et 10 remplaçants.

## 1. Tirer les avis

Sont éligibles les avis de la base RustSec, au commit fixé dans
`src/rust_vex_agent/evaluation/projects.py`, qui :

- décrivent une faille corrigée ;
- ne sont ni `unmaintained`, ni `notice`, ni retirés ;
- portent sur une bibliothèque absente des cas `dev` et de la réserve.

L'ordre vient d'une empreinte SHA-256 calculée sur une graine et l'identifiant de l'avis. La graine est
le commit de la base RustSec : elle était fixée avant l'écriture de cette règle, donc personne ne l'a
choisie pour son résultat. Chacun peut refaire le tirage :

```zsh
python -m rust_vex_agent.evaluation draw
```

Si une bibliothèque a plusieurs avis, seul le premier tiré compte.

## 2. Trouver un projet pour chaque avis

On prend les avis dans l'ordre. Pour chacun, on parcourt les projets qui utilisent la bibliothèque, du
paquet le plus téléchargé au moins téléchargé sur crates.io, et on garde **le premier** qui remplit
toutes ces conditions :

- son dépôt git est public et contient un `Cargo.lock` à sa racine ;
- il fournit un programme (`src/main.rs`, `src/bin/` ou `[[bin]]`), pas seulement une bibliothèque ;
- la bibliothèque est une dépendance directe, hors dépendances de test ;
- un commit de sa branche principale utilise une version touchée : on prend le plus récent ;
- sa version actuelle n'est plus touchée ;
- il n'est pas déjà dans les cas `dev`, dans la réserve ou dans la liste.

Si aucun des **20 premiers projets** ne convient, on passe à l'avis suivant. On note pourquoi chaque
projet a été écarté. Un projet dont la version actuelle est encore touchée n'est pas nommé dans ce qu'on
publie : il est peut-être exposé.

La commande `python -m rust_vex_agent.evaluation search` applique cette règle.

**Une limite à publier** : crates.io ne connaît que les paquets publiés, et leurs dépendances
actuelles. Un programme jamais publié, ou qui a abandonné la bibliothèque, ne peut pas être tiré.

**On n'écarte jamais un cas** parce qu'il est trop facile, trop difficile ou mal traité par une
méthode.

## 3. Étiqueter, au début de la phase 3

Les verdicts sont inconnus au moment du tirage, qui peut donc être déséquilibré. On étiquette les 30 cas
dans l'ordre jusqu'à en avoir 20, avec **12 cas au maximum par verdict** : au-delà, on passe au suivant.
Ce tri dépend du verdict établi à la main, jamais de la réponse d'une méthode.

Si les 30 cas ne suffisent pas, on publie la répartition obtenue.

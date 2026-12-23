# dataset — phase 0

Les cas étiquetés à la main qui servent à mesurer l'agent et ses références, un fichier par cas dans
`cases/`. Les règles d'étiquetage et le format restent à écrire : c'est la première tâche de la phase 0.

Questions à trancher avant le premier cas :

1. **Que veut dire « affecté » ?** Le projet appelle la fonction vulnérable, ou faut-il aussi que les
   conditions décrites par l'avis soient réunies ?
2. **Quel code compte ?** Features par défaut ou toutes ? Tests et exemples exclus ?
3. **Quels projets ?** Critères de choix écrits d'avance, pour ne pas prendre les cas faciles.
4. **Quels avis ?** Les avis `unmaintained` et `notice` ne décrivent pas une faille à chercher dans le
   code : à exclure sans doute.

---
layout: page
title: about
lang: fr
ref: about
permalink: /fr/about/
cmd: cat about.md
description: "Qui tient ce site et ce qu'on y trouve."
---

Je suis {{ site.author }}. Je bosse comme Purple Teamer, ingénieur détection et intervenant en réponse à incident dans un SOC. C'est ici que j'écris sur mes recherches en sécurité.

[articles/]({{ '/fr/articles/' | relative_url }}) contient des write-ups et des notes. [files/]({{ '/fr/files/' | relative_url }}) contient des scripts et des outils bruts.

## À propos des fichiers

Tout ce qui se trouve sous `raw/` dans le [dépôt](https://github.com/{{ site.github_username }}/{{ site.github_username }}.github.io) est servi tel quel à `{{ site.url }}/raw/<chemin>`. Ce que vous récupérez est octet pour octet ce qui est dans git.

Chaque fichier a une page d'aperçu avec coloration syntaxique, et vous trouverez les empreintes SHA-256 dans [SHA256SUMS.txt]({{ '/files/SHA256SUMS.txt' | relative_url }}) pour vérifier que ce que vous avez téléchargé correspond bien à ce que j'ai publié. (Cela dit, une somme de contrôle ne vous dira pas si un script est une bonne idée - lisez-le toujours d'abord.)

## Ailleurs

- [github.com/{{ site.github_username }}](https://github.com/{{ site.github_username }})
- [flux atom]({{ '/feed.xml' | relative_url }})

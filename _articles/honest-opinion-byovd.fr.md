---
title: "BYOVD : une technique, pas un nouveau bypass d'EDR"
date: 2026-08-24 12:00:00 +0200
description: "Mon avis honnête sur le concept de BYOVD (Bring Your Own Vulnerable Driver) et ses implications pour les blue teamers."
tags: [SOC, BYOVD]
draft: false
lang: fr
ref: honest-opinion-byovd
permalink: /fr/articles/honest-opinion-byovd/
---

# Introduction

Je passe mes journées dans un SOC, et le BYOVD est un de ces sujets qui a l'air clean dans un talk de conf et qui atterrit en mal de crâne sur mon bureau. BYOVD signifie **« Bring Your Own Vulnerable Driver »** (apportez votre propre driver vulnérable) : on charge un driver légitime mais vulnérable pour opérer au niveau le plus bas accessible du noyau, et de là on peut contourner un EDR. Ça, c'est réel. Ce dont je veux parler ici, c'est la manière dont certains chercheurs le présentent, et ce que ce cadrage coûte aux gens comme moi qui doivent en répondre ensuite.

![BYOVD](/assets/img/honest-opinion-byovd/cover.png)


# Sommaire

- [C'est quoi le BYOVD ?](#cest-quoi-le-byovd-)
- [Pourquoi ça m'embête en SOC](#pourquoi-ça-membête-en-soc)
- [Conclusion](#conclusion)
- [Références](#références)

# C'est quoi le BYOVD ?

Je ne vais pas plonger en profondeur dans les détails techniques du fonctionnement d'un driver noyau, mais je vais donner un bref aperçu du concept. Un **driver noyau est un bout de logiciel qui tourne dans l'espace noyau et a un accès direct au matériel et aux ressources système**. Il peut effectuer des opérations privilégiées qui ne sont pas accessibles aux applications en mode utilisateur.

Par exemple, pour surveiller correctement un processus, les EDR s'appuient sur des drivers noyau pour se greffer sur le processus et intercepter ses appels système. Ça leur permet de surveiller le comportement du processus et de détecter toute activité malveillante.

Cependant, si un attaquant arrive à charger un driver vulnérable dans le noyau, il peut potentiellement contourner les mécanismes de surveillance et de détection de l'EDR. Une fois ce driver vulnérable chargé, il dispose essentiellement d'une backdoor vers l'espace noyau. De là, il peut **désactiver les hooks de l'EDR, couper la télémétrie, ou même créer un canal de communication que l'EDR ne voit pas**. La raison pour laquelle ça marche si bien, c'est que **l'EDR lui-même n'est qu'un logiciel de plus qui tourne sur le système - il n'a pas de pouvoirs magiques**. Si un attaquant peut atteindre le noyau avec des privilèges administrateur, il peut déjouer toutes les protections userland en place. Et le pire ? Le driver vulnérable qu'il utilise est souvent signé et légitime, donc il contourne l'application de la signature des drivers. C'est comme passer par la porte d'entrée au lieu d'essayer de défoncer la fenêtre.

# Pourquoi ça m'embête en SOC

Dans le milieu cyber, il y a constamment des chercheurs qui débarquent avec des accroches débiles du genre « nouveau bypass d'EDR dans la dernière version ». Ce qui m'agace vraiment avec ces affirmations trompeuses, c'est que, en fait, non - vous n'avez pas trouvé un nouveau bypass. Vous avez certes identifié un nouveau driver vulnérable qui vous permet de contourner la surveillance de l'EDR. Mais le TTP sous-jacent reste le même et demeure une technique BYOVD.

Ce genre de comportement est difficile à gérer pour les blue teamers et les met souvent dans des situations gênantes. Que le SOC soit managé ou interne, il n'est pas rare que le client final demande une explication suite à la publication de ce type d'article ou de talk. On finit généralement avec des questions comme : « Je paie des centaines de dollars pour cet EDR, et pourtant il a encore été contourné ??? ». Et le blue teamer se retrouve avec la tâche d'expliquer que oui, il y a un nouveau driver vulnérable qui permet un bypass d'EDR, mais non, ce n'est pas une nouvelle technique. C'est toujours du BYOVD, mais ce que le client a entendu c'est « mon EDR est contourné par une nouvelle technique » et il pense donc qu'il n'est pas assez bon.

Ce que je dénonce ici, c'est la manière dont ces chercheurs présentent leurs trouvailles. Ils font un boulot incroyable pour trouver ces drivers et aider le monde de la cybersécurité à avancer vers un futur plus sûr (et sincèrement merci pour ça, les gars). Mais certains d'entre eux créent aussi beaucoup de confusion et de frustration pour les blue teamers qui doivent gérer les retombées de leurs publications.

# Conclusion

Soyons clairs, je ne suis absolument pas en guerre contre les chercheurs qui publient leurs trouvailles sur le BYOVD. Je pense qu'ils font un super boulot et j'apprécie leur travail. Mais je pense que certains d'entre eux devraient être plus prudents sur la façon dont ils présentent leurs trouvailles. Ils devraient préciser qu'ils ont trouvé de nouveaux drivers vulnérables permettant du BYOVD, pas de nouvelles techniques. Je pense que ça fait aussi partie d'une tendance où tout le monde estime qu'il faut ramener la lumière sur soi à tout prix, même si ça implique d'utiliser des termes exagérés ou trompeurs. Mais c'est sûrement un problème plus large de la société dans laquelle on vit.

Je sais que ce blog n'a quasiment aucune visibilité, mais si par hasard vous lisez ça en tant que chercheur, s'il vous plaît soyez plus prudent sur la façon dont vous présentez vos trouvailles ;)

# Références

- [Picus Security - BYOVD Attacks Explained](https://www.picussecurity.com/resource/blog/what-are-bring-your-own-vulnerable-driver-byovd-attacks)
- [Druva - Weaponizing Trust: How BYOVD Tactics Bypass EDR](https://www.druva.com/blog/weaponizing-trust-byovd)
- [Bitdefender - What is BYOVD](https://techzone.bitdefender.com/en/tech-explainers/what-is-bring-your-own-vulnerable-driver--byovd-.html)
- [Vectra - EDR Evasion Techniques](https://www.vectra.ai/topics/edr-evasion)
- [MINE2 - EDR Killers 2026](https://mine2.io/blog/2026-03-18-edr-killers-deception-survives/)
- [GitHub - BlackSnufkin BYOVD Research](https://github.com/BlackSnufkin/BYOVD)

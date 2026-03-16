# 🛡️ Fast Stealth Port Scanner (Scapy & Multithreading)

## 📌 Description
Ce projet est un outil d'audit réseau haute performance développé en **Python** utilisant la bibliothèque **Scapy**. Il permet de scanner les ports TCP et UDP d'une cible donnée en combinant des techniques de scan furtif (**TCP SYN Scan**) et de parallélisation pour une exécution rapide.

Ce script a été conçu pour être à la fois pédagogique et efficace, illustrant les concepts de bas niveau du protocole TCP/IP et la gestion de la concurrence.

## ✨ Fonctionnalités
- **TCP SYN Scan (Furtif)** : Envoie des paquets SYN et analyse les réponses sans établir de connexion complète (Three-way handshake partiel) pour rester discret.
- **UDP Scan** : Identifie les ports UDP ouverts ou filtrés en analysant les réponses ICMP (Destination Unreachable).
- **Multithreading** : Utilisation de `ThreadPoolExecutor` pour scanner plusieurs ports simultanément, ce qui rend l'outil jusqu'à 20 fois plus rapide qu'un scanner séquentiel classique.
- **Analyse ICMP** : Détection précise des ports filtrés par des pare-feu via l'analyse des messages de contrôle ICMP.

## 🛠️ Technologies Utilisées
- **Python 3**
- **Scapy** : Manipulation avancée de paquets réseau.
- **Concurrent Futures** : Gestion du multithreading.
- **OS/Sys** : Gestion des privilèges système (nécessite les droits root/sudo pour la manipulation de sockets bruts).

## 🚀 Installation & Utilisation

### Prérequis
Assurez-vous d'avoir Python installé et installez la bibliothèque Scapy :
```
pip install scapy
```
Le script nécessite des privilèges élevés pour forger des paquets réseau :
```
sudo python portscanner.py
```
📊 Exemple de Sortie
```
==================================================
Lancement du scan sur 127.0.0.1 (30 threads)
==================================================

[!] Port 80/tcp is OPEN
[!] Port 443/tcp is OPEN

==================================================
  RÉSUMÉ DES RÉSULTATS
==================================================
Ports ouverts         : 80/tcp, 443/tcp
Ports filtrés         : 5
Ports fermés          : 1017
==================================================
```

## ⚖️ Avertissement
Cet outil est destiné à un usage strictement éducatif et pour des tests d'intrusion autorisés. L'utilisation de ce scanner sur des réseaux ou des machines sans autorisation explicite est illégale.

Développé par [KWFD306]

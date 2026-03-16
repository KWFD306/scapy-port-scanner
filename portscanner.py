from scapy.all import *
import sys
import os
from concurrent.futures import ThreadPoolExecutor # Pour le multithreading

class PortScanner:
    def __init__(self, target, threads=20):
        self.target = target
        self.timeout = 1.0
        self.max_threads = threads

    def tcp_syn_scan(self, port):
        """Scan TCP SYN (furtif)"""

        # 1. Créer le paquet IP/TCP avec flag SYN
        paquet = IP(dst=self.target) / TCP(dport=port, flags='S')
    
        # 2. Envoyer et attendre la réponse
        reponse = sr1(paquet, timeout=self.timeout, verbose=0)
    
        # 3. Analyser la réponse
        if reponse is None:
            return 'filtered'
    
        #vérifier les flags TCP
        if reponse.haslayer(TCP):
            flags= reponse[TCP].flags

            if flags & 0x12 == 0x12:  # SYN + ACK (0x12 = 18 en décimal)
                #on envoie RST pour fermer proprement
                rst_paquet = IP(dst=self.target) / TCP(dport=port, flags='R')
                send(rst_paquet, verbose=0)
                return 'open'
            elif flags & 0x04:  # couvre RST seul et RST/ACK
                return 'closed'
    
        #Vérifier ICMP (pour filtered)
        if reponse.haslayer(ICMP):
            if reponse[ICMP].type == 3:
                return 'filtered'
        
        return 'filtered'

    def udp_scan(self, port):
        """Scan UDP"""
        # 1. Créer le paquet IP/UDP avec flag SYN
        paquet = IP(dst=self.target) / UDP(dport=port)
    
        # 2. Envoyer et attendre la réponse
        reponse = sr1(paquet, timeout=self.timeout, verbose=0)
    
        # 3. Analyser la réponse
        if reponse is None:
            # Pas de réponse = soit ouvert, soit filtré (impossible à différencier)
            return 'open|filtered'
    
        if reponse.haslayer(UDP):
            return 'open'
    
        #Vérifier ICMP 
        if reponse.haslayer(ICMP):
            if reponse[ICMP].type == 3:
                if reponse[ICMP].code == 3:
                    return 'closed'
                else:
                    return 'filtered'
        
        return 'open|filtered'
    
    def scan(self, port, protocol='tcp'):
        """Fonction principal de scan"""
        print(f'Scanning {self.target}:{port}/{protocol}')
        if protocol.lower() == 'tcp':
             return self.tcp_syn_scan(port)
        elif protocol.lower() == 'udp':
            return self.udp_scan(port)
        else:
            return 'unsupported'

    def scan_port_wrapper (self, args):
        """Wrapper pour passer plusieurs arguments aux threads"""
        port, protocol = args
        status = self.scan(port, protocol)
        return (port, protocol, status)

    def scan_all_fast(self, start=1, end =100):
        """Version multi-threadée du scanner"""
        print (f"\n{'='*50}")
        print(f"Lancement du scan rapide sur {self.target} ({self.max_threads} threads)")
        print(f"{'='*50}\n")

        results = {'open': [], 'filtered': [], 'open|filtered': [], 'closed': []}

        #scan TCP
        tasks = []
        for port in range(start, end + 1):
            tasks.append((port, 'tcp'))
            tasks.append((port, 'udp')) # Optionnel : décommente pour l'UDP

        # Utilisation du ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=self.max_threads) as executor:
            # map exécute la fonction sur chaque tâche en parallèle
            for port, proto, status in executor.map(self.scan_port_wrapper, tasks):
                if status in results:
                    results[status].append(f"{port}/{proto}")

        #résumé des résultats
        print(f"\n{'='*50}")
        print(f"  RESULTS")
        print(f"{'='*50}")
        print(f"[+] Open ports                : {results['open'] if results['open'] else 'none'}")
        print(f"[+] Closed ports              : {results['closed'] if results['closed'] else 'none'}")
        print(f"[~] Open|filtered ports       : {results['open|filtered'] if results['open|filtered'] else 'none'}")
        print(f"[?] Filtered ports            : {len(results['filtered'])} ports")
        print(f"{'='*50}\n")

if __name__ == '__main__':
    #vérifier les privilèges 
    if os.geteuid() != 0:
        print("ce script nécessite les privilèges root (sudo)")
        sys.exit(1)
    
    target = '127.0.0.1'
    scanner = PortScanner(target, threads=30)
    scanner.scan_all_fast(1, 10)
   




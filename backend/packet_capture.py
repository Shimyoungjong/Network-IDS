from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP, ICMP
from datetime import datetime
from collections import defaultdict

class PacketAnalyzer:
    def __init__(self):
        self.packet_stats = defaultdict(int)
        self.syn_flood_threshold = 50
        self.port_scan_threshold = 3
        self.large_packet_threshold = 1000
        self.large_packet_count_threshold = 1  # ← 5에서 1로 변경!
        self.icmp_flood_threshold = 100
        
        self.recent_packets = []
        self.alerts = []
        self.tcp_count = 0
        self.udp_count = 0
        self.icmp_count = 0
        self.other_count = 0
        self.packet_counter = 0
        
        self.total_syn_flood_count = 0
        self.total_port_scan_count = 0
        self.total_large_packet_count = 0
        self.total_suspicious_flag_count = 0
        self.total_icmp_flood_count = 0
        
    def analyze_packet(self, packet):
        """패킷 분석"""
        if not packet.haslayer(IP):
            return None
        
        self.packet_counter += 1
        
        protocol_map = {
            6: 'TCP',
            17: 'UDP',
            1: 'ICMP'
        }
        protocol_name = protocol_map.get(packet[IP].proto, 'OTHER')
        
        if protocol_name == 'TCP':
            self.tcp_count += 1
        elif protocol_name == 'UDP':
            self.udp_count += 1
        elif protocol_name == 'ICMP':
            self.icmp_count += 1
        else:
            self.other_count += 1
            
        packet_info = {
            'id': f"{self.packet_counter}_{datetime.now().timestamp()}",
            'timestamp': datetime.now().strftime('%H:%M:%S'),
            'src_ip': packet[IP].src,
            'dst_ip': packet[IP].dst,
            'protocol': protocol_name,
            'length': len(packet),
            'src_port': 0,
            'dst_port': 0,
            'flags': '',
            'has_anomalies': False,
            'info': ''
        }
        
        # 대용량 패킷 탐지
        packet_length = len(packet)
        if packet_length > self.large_packet_threshold:
            self.packet_stats['large_packet_count'] += 1
            packet_info['has_anomalies'] = True
        
        # TCP 패킷 분석
        if packet.haslayer(TCP):
            packet_info['src_port'] = packet[TCP].sport
            packet_info['dst_port'] = packet[TCP].dport
            
            flags = []
            if packet[TCP].flags.S: flags.append('SYN')
            if packet[TCP].flags.A: flags.append('ACK')
            if packet[TCP].flags.F: flags.append('FIN')
            if packet[TCP].flags.P: flags.append('PSH')
            if packet[TCP].flags.R: flags.append('RST')
            if packet[TCP].flags.U: flags.append('URG')
            
            packet_info['flags'] = ','.join(flags) if flags else ''
            
            suspicious_flags = self.check_suspicious_flags(packet[TCP])
            if suspicious_flags:
                self.packet_stats['suspicious_flag_count'] += 1
                packet_info['has_anomalies'] = True
            
            if packet[TCP].flags.S and not packet[TCP].flags.A:
                self.packet_stats['syn_count'] += 1
                dst_port_key = f"syn_to_port_{packet[TCP].dport}"
                self.packet_stats[dst_port_key] += 1
                scan_key = f"scan_{packet[IP].src}_{packet[TCP].dport}"
                self.packet_stats[scan_key] += 1
        
        # UDP 패킷
        elif packet.haslayer(UDP):
            packet_info['src_port'] = packet[UDP].sport
            packet_info['dst_port'] = packet[UDP].dport
        
        # ICMP 패킷
        elif packet.haslayer(ICMP):
            icmp_type = packet[ICMP].type
            packet_info['info'] = f"ICMP Type {icmp_type}"
            
            self.packet_stats['icmp_count_per_sec'] += 1
            icmp_key = f"icmp_{packet[IP].src}"
            self.packet_stats[icmp_key] += 1
        
        # info 생성
        if not packet_info['info']:
            packet_info['info'] = f"{protocol_name} from {packet_info['src_ip']}:{packet_info['src_port']} to {packet_info['dst_ip']}:{packet_info['dst_port']}"
            if packet_info['flags']:
                packet_info['info'] += f" [{packet_info['flags']}]"
            
        return packet_info
    
    def check_suspicious_flags(self, tcp_layer):
        """의심스러운 TCP 플래그 조합 체크"""
        flags = tcp_layer.flags
        
        if flags == 0:
            return "NULL Scan"
        
        if flags.F and flags.P and flags.U:
            return "XMAS Scan"
        
        if flags.F and not flags.A and not flags.S:
            return "FIN Scan"
        
        if flags.S and flags.F:
            return "SYN+FIN (Invalid)"
        
        if flags.S and flags.R:
            return "SYN+RST (Invalid)"
        
        return None
    
    def detect_threats(self):
        """위협 탐지"""
        threats = []
        
        # 1. SYN Flood 탐지
        for key, count in self.packet_stats.items():
            if key.startswith('syn_to_port_'):
                port = key.split('_')[-1]
                if count > self.syn_flood_threshold:
                    self.total_syn_flood_count += 1
                    threats.append({
                        'type': 'SYN_FLOOD',
                        'severity': 'HIGH',
                        'message': f"SYN Flood 공격 탐지! 포트 {port}로 {count} packets/sec",
                        'timestamp': datetime.now().isoformat()
                    })
                    break
        
        # 2. 포트 스캔 탐지
        port_scan_ips = {}
        for key, count in self.packet_stats.items():
            if key.startswith('scan_'):
                parts = key.split('_')
                if len(parts) >= 3:
                    ip = parts[1]
                    port = parts[2]
                    if ip not in port_scan_ips:
                        port_scan_ips[ip] = set()
                    port_scan_ips[ip].add(port)
        
        for ip, ports in port_scan_ips.items():
            if len(ports) > self.port_scan_threshold:
                self.total_port_scan_count += 1
                threats.append({
                    'type': 'PORT_SCAN',
                    'severity': 'MEDIUM',
                    'message': f"포트 스캔 탐지! IP: {ip} ({len(ports)} ports)",
                    'timestamp': datetime.now().isoformat()
                })
        
        # 3. 대용량 패킷 탐지 (if not syn_flood_detected 제거!)
        large_packet_count = self.packet_stats.get('large_packet_count', 0)
        if large_packet_count > self.large_packet_count_threshold:
            self.total_large_packet_count += 1
            threats.append({
                'type': 'LARGE_PACKET',
                'severity': 'MEDIUM',
                'message': f"대용량 패킷 공격 탐지! ({large_packet_count} packets/sec)",
                'timestamp': datetime.now().isoformat()
            })
        
        # 4. 의심 플래그 탐지
        suspicious_flag_count = self.packet_stats.get('suspicious_flag_count', 0)
        if suspicious_flag_count > 0:
            self.total_suspicious_flag_count += 1
            threats.append({
                'type': 'SUSPICIOUS_FLAG',
                'severity': 'MEDIUM',
                'message': f"의심스러운 플래그 탐지! ({suspicious_flag_count} packets/sec)",
                'timestamp': datetime.now().isoformat()
            })
        
        # 5. ICMP Flood 탐지
        icmp_count = self.packet_stats.get('icmp_count_per_sec', 0)
        if icmp_count > self.icmp_flood_threshold:
            self.total_icmp_flood_count += 1
            threats.append({
                'type': 'ICMP_FLOOD',
                'severity': 'HIGH',
                'message': f"ICMP Flood 공격 탐지! ({icmp_count} packets/sec)",
                'timestamp': datetime.now().isoformat()
            })
        
        return threats
    
    def reset_stats(self):
        """통계 초기화"""
        self.packet_stats.clear()
    
    def get_stats(self):
        """통계 반환"""
        return {
            'total': self.packet_counter,
            'tcp': self.tcp_count,
            'udp': self.udp_count,
            'icmp': self.icmp_count,
            'other': self.other_count
        }

# 전역 analyzer 인스턴스
analyzer = PacketAnalyzer()

def packet_callback(packet):
    packet_info = analyzer.analyze_packet(packet)
    if packet_info:
        analyzer.recent_packets.append(packet_info)
        if len(analyzer.recent_packets) > 100:
            analyzer.recent_packets.pop(0)

def start_capture(interface='bridge100'):
    """패킷 캡처 시작"""
    if interface:
        print(f"패킷 캡처 시작: {interface}")
    else:
        print(f"패킷 캡처 시작: 모든 인터페이스")
    
    try:
        sniff(iface=interface, prn=packet_callback, store=False, promisc=True)
    except Exception as e:
        print(f"캡처 에러: {e}")

if __name__ == "__main__":
    start_capture()

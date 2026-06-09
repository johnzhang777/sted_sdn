from log.log import LoggerConfig
import traceback
import re

logger = LoggerConfig.get_logger(__name__)

def decode_payload(payload_str, default="Normal"):
        try:
            if not payload_str.startswith("Normal"):
                payload_str = bytes.fromhex(payload_str.replace(':', '')).decode('utf-8', errors='ignore')
                # print(payload_str)

                match = re.search(r"Normal.*Traffic", payload_str)
                if match:
                    payload_str = match.group(0)
                    
                else:
                    match = re.search(r"(\w+)Res", payload_str)
                    if match:
                        return match.group(0)
                    else:
                        match = re.search(r"(\w+)Attack", payload_str)
                        if match:
                            return match.group(0)
                        else:
                            return "Unknown"
            else:
                return payload_str
            return payload_str
        except Exception as e:
            return default

def parse_packet(packet):
        packet_info = {
            'packet_length': None,
            'ttl': None,
            'source_mac': None,
            'destination_mac': None,
            'source_ip': None,
            'destination_ip': None,
            'protocol': None,
            'source_port': {},
            'destination_port': {},
            'flag': None,
            'tcp_flags': None,
            'timestamp': None,
            'label': 0
        }

        try:
            payload = None
            packet_info['packet_length'] = getattr(packet, 'length', None)
            packet_info['timestamp'] = float(packet.frame_info.time_epoch)

            if 'eth' in packet:
                packet_info['source_mac'] = packet.eth.src
                packet_info['destination_mac'] = packet.eth.dst

            if 'ip' not in packet:
                packet_info['flag'] = "NoIPProtocol"
                return None

            ip_layer = packet.ip
            packet_info.update({
                'source_ip': ip_layer.src,
                'destination_ip': ip_layer.dst,
                'protocol': ip_layer.proto,
                'ttl': ip_layer.ttl
            })

            if 'tcp' in packet:
                tcp_layer = packet.tcp
                packet_info['source_port']['tcp'] = tcp_layer.srcport
                packet_info['destination_port']['tcp'] = tcp_layer.dstport
                packet_info['tcp_flags'] = tcp_layer.flags
                
                
                if packet_info['tcp_flags'] == '0x00000014':
                    payload = 'ACKAttackRes'
                else:
                    payload = getattr(tcp_layer, 'payload', 'NormalTCPTraffic')
                    payload = decode_payload(payload, "Normal")

            if 'udp' in packet:
                udp_layer = packet.udp
                packet_info['source_port']['udp'] = udp_layer.srcport
                packet_info['destination_port']['udp'] = udp_layer.dstport
                udp_data = getattr(packet, 'data', None)
                packet_info['tcp_flags'] = 0
                if not udp_data:
                    payload = "Normal"
                else:
                    payload = getattr(udp_data, 'data', 'NormalUDPTraffic')
                payload = decode_payload(payload, "Normal")

            if 'icmp' in packet:
                icmp_layer = packet.icmp
                packet_info['icmp_type'] = icmp_layer.type
                packet_info['icmp_code'] = icmp_layer.code
                payload = getattr(icmp_layer, 'data', 'NormalICMPTraffic')
                payload = decode_payload(payload, "Normal")

        except AttributeError as ae:
            logger.error(f"AttributeError while parsing packet: {ae}")
        except Exception as e:
            logger.error(f"Unexpected error occurred: {e}")
            logger.error(traceback.format_exc(), exc_info=True)

        packet_info['flag'] = payload or "Normal"
        if not packet_info['flag'].startswith("Normal"):
            packet_info['label'] = 1
        # logger.info(packet_info)
        return packet_info
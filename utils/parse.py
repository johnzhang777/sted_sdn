import re
import traceback

from log.log import LoggerConfig

logger = LoggerConfig.get_logger(__name__)

TCP_RESET_FLAGS = '0x00000014'
DEFAULT_NORMAL_FLAG = "Normal"
NORMAL_PAYLOAD_PATTERN = r"Normal.*Traffic"
RESPONSE_PATTERN = r"(\w+)Res"
ATTACK_PATTERN = r"(\w+)Attack"


def decode_payload(payload_str, default=DEFAULT_NORMAL_FLAG):
    try:
        if payload_str.startswith(DEFAULT_NORMAL_FLAG):
            return payload_str

        decoded_payload = bytes.fromhex(payload_str.replace(':', '')).decode('utf-8', errors='ignore')

        for pattern in (NORMAL_PAYLOAD_PATTERN, RESPONSE_PATTERN, ATTACK_PATTERN):
            match = re.search(pattern, decoded_payload)
            if match:
                return match.group(0)

        return "Unknown"
    except Exception:
        return default


def _build_packet_info():
    return {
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
        'label': 0,
    }


def _parse_tcp_payload(packet, packet_info):
    tcp_layer = packet.tcp
    packet_info['source_port']['tcp'] = tcp_layer.srcport
    packet_info['destination_port']['tcp'] = tcp_layer.dstport
    packet_info['tcp_flags'] = tcp_layer.flags

    if packet_info['tcp_flags'] == TCP_RESET_FLAGS:
        return 'ACKAttackRes'

    payload = getattr(tcp_layer, 'payload', 'NormalTCPTraffic')
    return decode_payload(payload, DEFAULT_NORMAL_FLAG)


def _parse_udp_payload(packet, packet_info):
    udp_layer = packet.udp
    packet_info['source_port']['udp'] = udp_layer.srcport
    packet_info['destination_port']['udp'] = udp_layer.dstport
    packet_info['tcp_flags'] = 0

    udp_data = getattr(packet, 'data', None)
    if not udp_data:
        return DEFAULT_NORMAL_FLAG

    payload = getattr(udp_data, 'data', 'NormalUDPTraffic')
    return decode_payload(payload, DEFAULT_NORMAL_FLAG)


def _parse_icmp_payload(packet, packet_info):
    icmp_layer = packet.icmp
    packet_info['icmp_type'] = icmp_layer.type
    packet_info['icmp_code'] = icmp_layer.code
    payload = getattr(icmp_layer, 'data', 'NormalICMPTraffic')
    return decode_payload(payload, DEFAULT_NORMAL_FLAG)


def parse_packet(packet):
    packet_info = _build_packet_info()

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
        packet_info.update(
            {
                'source_ip': ip_layer.src,
                'destination_ip': ip_layer.dst,
                'protocol': ip_layer.proto,
                'ttl': ip_layer.ttl,
            }
        )

        if 'tcp' in packet:
            payload = _parse_tcp_payload(packet, packet_info)

        if 'udp' in packet:
            payload = _parse_udp_payload(packet, packet_info)

        if 'icmp' in packet:
            payload = _parse_icmp_payload(packet, packet_info)

    except AttributeError as error:
        logger.error(f"AttributeError while parsing packet: {error}")
    except Exception as error:
        logger.error(f"Unexpected error occurred: {error}")
        logger.error(traceback.format_exc(), exc_info=True)

    packet_info['flag'] = payload or DEFAULT_NORMAL_FLAG
    if not packet_info['flag'].startswith(DEFAULT_NORMAL_FLAG):
        packet_info['label'] = 1
    return packet_info

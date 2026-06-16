from IPy import IP


def _extract_first_port(port_mapping):
    if port_mapping:
        return int(next(iter(port_mapping.values())))
    return 0


def _convert_tcp_flags(raw_flags):
    if raw_flags is None:
        return 0

    try:
        tcp_flags_value = str(raw_flags) if not isinstance(raw_flags, str) else raw_flags
        return int(tcp_flags_value, 16) if isinstance(tcp_flags_value, str) else int(tcp_flags_value)
    except Exception as error:
        print("Error: Invalid tcp_flags value:", error)
        return 0


def clean_pkt_info(pkt_info: list):
    cleaned_pkt_info = []
    attack_count = 0

    for packet in pkt_info:
        cleaned_packet = {
            'source_ip': int(IP(packet['source_ip']).int()),
            'destination_ip': int(IP(packet['destination_ip']).int()),
            'source_port': _extract_first_port(packet['source_port']),
            'destination_port': _extract_first_port(packet['destination_port']),
            'protocol': int(packet['protocol']),
            'packet_length': int(packet['packet_length']),
            'ttl': int(packet['ttl']),
            'label': int(packet['label']),
            'timestamp': float(packet['timestamp']),
            'tcp_flags': _convert_tcp_flags(packet.get('tcp_flags')),
        }
        cleaned_pkt_info.append(cleaned_packet)

        if cleaned_packet['label'] == 1:
            attack_count += 1

    return cleaned_pkt_info, attack_count

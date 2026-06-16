from ryu.controller import ofp_event
from ryu.controller.handler import DEAD_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.lib import hub

from controller import SimpleSwitch13

MONITOR_INTERVAL_SECONDS = 10


class MyMonitor(SimpleSwitch13):
    def __init__(self, *args, **kwargs):
        super(MyMonitor, self).__init__(*args, **kwargs)
        self.datapaths = {}
        self.monitor_thread = hub.spawn(self._monitor_send_datapath)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _state_change_handler(self, ev):
        datapath = ev.datapath
        if ev.state == MAIN_DISPATCHER:
            if datapath.id not in self.datapaths:
                self.datapaths[datapath.id] = datapath
        elif ev.state == DEAD_DISPATCHER:
            if datapath.id in self.datapaths:
                del self.datapaths[datapath.id]

    def _monitor_send_datapath(self):
        while True:
            for datapath in self.datapaths.values():
                self._request_status(datapath)
            hub.sleep(MONITOR_INTERVAL_SECONDS)

    def _request_status(self, datapath):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        req = parser.OFPFlowStatsRequest(datapath)
        datapath.send_msg(req)

        req = parser.OFPPortStatsRequest(datapath, 0, ofproto.OFPP_ANY)
        datapath.send_msg(req)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_status_reply_handler(self, ev):
        body = ev.msg.body

        self.logger.info("Flow Stats Reply from datapath: %016x", ev.msg.datapath.id)
        self.logger.info(
            "%16s %16s %10s %18s %18s %5s %5s %3s %3s %3s %3s %3s"
            % (
                "IP Src",
                "IP Dst",
                "IP Proto",
                "Eth Src",
                "Eth Dst",
                "Port Src",
                "Port Dst",
                "Action Port",
                "Action Type",
                "package count",
                "byte count",
                "duration",
            )
        )

        for stat in [flow for flow in body if flow.priority == 1]:
            ip_src = stat.match.get('ipv4_src', 'N/A')
            ip_dst = stat.match.get('ipv4_dst', 'N/A')
            ip_proto = stat.match['ip_proto']
            eth_src = stat.match['eth_src']
            eth_dst = stat.match['eth_dst']
            port_src = stat.match.get('tcp_src', stat.match.get('udp_src', 'N/A'))
            port_dst = stat.match.get('tcp_dst', stat.match.get('udp_dst', 'N/A'))
            action_port = stat.instructions[0].actions[0].port
            action_type = stat.instructions[0].actions[0].type
            packet_count = stat.packet_count
            byte_count = stat.byte_count
            duration_sec = stat.duration_sec
            duration_nsec = stat.duration_nsec
            duration = round(duration_sec + duration_nsec * 10 ** -9, 4)

            self.logger.info(
                "%16s %16s %10s %18s %18s %5s %5s %3s %3s %3s %3s %3s"
                % (
                    ip_src,
                    ip_dst,
                    ip_proto,
                    eth_src,
                    eth_dst,
                    port_src,
                    port_dst,
                    action_port,
                    action_type,
                    packet_count,
                    byte_count,
                    duration,
                )
            )

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def _port_status_reply_handler(self, ev):
        body = ev.msg.body
        self.logger.info("Port Stats Reply from datapath: %016x", ev.msg.datapath.id)
        self.logger.info(
            '%-8s %-8s %-8s %-8s %-8s %-8s',
            'datapath',
            'port_no',
            'rx-pkts',
            'tx-pkts',
            'rx-bytes',
            'tx-bytes',
        )

        for stat in body:
            self.logger.info(
                '%08x %-8x %-8d %-8d %-8d %-8d',
                ev.msg.datapath.id,
                stat.port_no,
                stat.rx_packets,
                stat.tx_packets,
                stat.rx_bytes,
                stat.tx_bytes,
            )

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, arp
from ryu.lib import mac, ip


class MitmDetector(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(MitmDetector, self).__init__(*args, **kwargs)
        self.mac_to_port = {}        # DPID -> {MAC -> Port}
        self.arp_count = {}          # (DPID, Port) -> count
        self.ip_mac = {}             # IP -> MAC binding
        self.ARP_THRESHOLD = 20      # Ngưỡng ARP flood

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        # Flow mặc định: gửi tất cả về controller
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                          ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 0, match, actions)

    def add_flow(self, datapath, priority, match, actions, idle_timeout=0):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS,
                                             actions)]
        mod = parser.OFPFlowMod(datapath=datapath,
                                 priority=priority,
                                 match=match,
                                 idle_timeout=idle_timeout,
                                 instructions=inst)
        datapath.send_msg(mod)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        dpid = datapath.id
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)

        if eth.ethertype == 0x0806:  # Nếu là gói ARP
            arp_pkt = pkt.get_protocol(arp.arp)

            key = (dpid, in_port)
            self.arp_count.setdefault(key, 0)
            self.arp_count[key] += 1

            # Phát hiện ARP Flood
            if self.arp_count[key] > self.ARP_THRESHOLD:
                self.logger.warning("⚠️ ARP Flood detected at dpid=%s port=%s", dpid, in_port)
                match = parser.OFPMatch(in_port=in_port)
                self.add_flow(datapath, 10, match, [], idle_timeout=60)  # drop
                return

            # Phát hiện ARP Spoofing
            ip_src = arp_pkt.src_ip
            mac_src = arp_pkt.src_mac

            if ip_src in self.ip_mac:
                if self.ip_mac[ip_src] != mac_src:
                    self.logger.warning("⚠️ ARP Spoofing detected: %s is spoofing %s", mac_src, ip_src)
                    match = parser.OFPMatch(in_port=in_port)
                    self.add_flow(datapath, 10, match, [], idle_timeout=60)
                    return
            else:
                self.ip_mac[ip_src] = mac_src

        # Logic forwarding
        dst = eth.dst
        src = eth.src

        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src] = in_port

        out_port = self.mac_to_port[dpid].get(dst, ofproto.OFPP_FLOOD)
        actions = [parser.OFPActionOutput(out_port)]

        match = parser.OFPMatch(in_port=in_port, eth_dst=dst)
        self.add_flow(datapath, 1, match, actions, idle_timeout=30)

        out = parser.OFPPacketOut(datapath=datapath,
                                  buffer_id=msg.buffer_id,
                                  in_port=in_port,
                                  actions=actions,
                                  data=msg.data)
        datapath.send_msg(out)


from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ipv4, tcp, udp, icmp

import csv
import os
import numpy as np
from tensorflow.keras.models import load_model
import joblib


class PacketCollector(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.csv_file = 'packet_features.csv'
        self.logger.info("✅ PacketCollector ready")

        # Load model & scaler
        self.model = joblib.load("random_forest_model.pkl")
        self.scaler = joblib.load("scaler.save")

        # Ghi header nếu file CSV chưa tồn tại
        if not os.path.isfile(self.csv_file):
            with open(self.csv_file, mode='w', newline='') as f:
                writer = csv.writer(f)
                writer.writerow([
                    "datapath_id", "in_port",
                    "time_to_live", "protocol", "tp_src", "tp_dst",
                    "icmpv4_code", "icmpv4_type", "packet_size_bytes",
                    "predicted_label"
                ])

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        dp = ev.msg.datapath
        ofp = dp.ofproto
        parser = dp.ofproto_parser

        # Luôn gửi toàn bộ gói về controller
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)]
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]

        dp.send_msg(parser.OFPFlowMod(
            datapath=dp,
            priority=0,
            match=match,
            instructions=inst,
            buffer_id=ofp.OFP_NO_BUFFER
        ))

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        dp = msg.datapath
        ofp = dp.ofproto
        parser = dp.ofproto_parser
        dpid = dp.id

        self.mac_to_port.setdefault(dpid, {})
        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        ip4 = pkt.get_protocol(ipv4.ipv4)
        tcp_pkt = pkt.get_protocol(tcp.tcp)
        udp_pkt = pkt.get_protocol(udp.udp)
        icmp_pkt = pkt.get_protocol(icmp.icmp)

        in_port = msg.match['in_port']
        src_mac = eth.src
        dst_mac = eth.dst

        self.mac_to_port[dpid][src_mac] = in_port
        out_port = self.mac_to_port[dpid].get(dst_mac, ofp.OFPP_FLOOD)

        # Gửi lại gói ra switch
        dp.send_msg(parser.OFPPacketOut(
            datapath=dp,
            in_port=in_port,
            actions=[parser.OFPActionOutput(out_port)],
            buffer_id=msg.buffer_id,
            data=None if msg.buffer_id != ofp.OFP_NO_BUFFER else msg.data
        ))

        if ip4 is None:
            return

        # Lấy thông tin cổng TCP/UDP
        if ip4.proto == 1:  # ICMP
            tp_src, tp_dst = 0, 0
        elif tcp_pkt:
            tp_src, tp_dst = tcp_pkt.src_port, tcp_pkt.dst_port
        elif udp_pkt:
            tp_src, tp_dst = udp_pkt.src_port, udp_pkt.dst_port
        else:
            tp_src, tp_dst = '', ''

        # ICMP details
        if ip4.proto in (6, 17):  # TCP, UDP
            icmp_code, icmp_type = -1, -1
        elif icmp_pkt:
            icmp_code, icmp_type = icmp_pkt.code, icmp_pkt.type
        else:
            icmp_code, icmp_type = '', ''

        # Tạo vector đặc trưng
        feature_vector = [
            dpid,
            in_port,
            ip4.ttl,
            ip4.proto,
            tp_src,
            tp_dst,
            icmp_code,
            icmp_type,
            len(msg.data),
        ]

        # Tiền xử lý và dự đoán
        X = np.array([feature_vector])
        X_scaled = self.scaler.transform(X)
        y_pred_prob = self.model.predict(X_scaled)
        y_pred = int(np.argmax(y_pred_prob, axis=1)[0])

        # Gán nhãn tên
        label_names = {0: "Normal", 1: "ARP Flooding", 2: "ARP Spoofing"}
        label_name = label_names.get(y_pred, "Unknown")

        # In ra terminal
        if y_pred == 1:
            print(f"\033[91m⚠️  ALERT: MITM Detected! Feature: {feature_vector}\nLabel: {label_name}\033[0m")
        else:
            print(f"✅ Feature: {feature_vector} → Label: {label_name}")

        # Ghi nhãn vào cuối dòng
        feature_vector.append(y_pred)
        self.log_to_csv(feature_vector)

    def log_to_csv(self, feature_vector):
        with open(self.csv_file, mode='a', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(feature_vector)


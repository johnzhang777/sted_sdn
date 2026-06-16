import threading

from mininet.node import OVSSwitch

from net.collector import PacketCollector

CAPTURE_SWITCH_NAME = 's2'
CAPTURE_INTERFACES = ['s2-eth2']


class CustomSwitch(OVSSwitch):
    def __init__(self, name, **params):
        super(CustomSwitch, self).__init__(name, **params)
        self.collector = PacketCollector()
        self.count = 0

    def start(self, *args, **kwargs):
        super(CustomSwitch, self).start(*args, **kwargs)

        if self.name == CAPTURE_SWITCH_NAME:
            capture = threading.Thread(
                target=self.collector.start_capture,
                args=(CAPTURE_INTERFACES,),
            )
            capture.start()

    def stop(self):
        if self.collector:
            self.collector.stop_capture()
        super(CustomSwitch, self).stop()
        return self.collector.count

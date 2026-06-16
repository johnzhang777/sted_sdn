import os

import yaml


class Config:
    """Load and expose project settings from `config.yaml`."""

    CONFIG_FILENAME = "config.yaml"

    def __init__(self):
        self.cnt = 0
        current_dir = os.path.dirname(os.path.abspath(__file__))
        config_file_path = os.path.join(current_dir, self.CONFIG_FILENAME)
        with open(config_file_path, "r") as file:
            self.config = yaml.safe_load(file)

    def get_ip(self, host):
        ip = self.config.get('host_ip')
        return ip[host.upper() + '_IP']

    def get_mac(self, host):
        mac = self.config.get('host_mac')
        return mac[host.upper() + '_MAC']

    def get_port(self, port_name):
        port = self.config.get('port')
        return port[port_name.upper() + '_PORT']

    def get_setting(self, setting, level='default'):
        attack_setting = self.config.get('traffic_settings').get(level.upper())
        return attack_setting[setting.upper()]

    def get_window_size(self):
        return self.config.get('window_size')

    def get_time_bin_size(self):
        return self.config.get('time_bin_size')

    def get_server(self):
        controller = self.config.get('controller')
        ip = controller.get('SERVER_IP')
        port = controller.get('SERVER_PORT')
        period = controller.get('PERIOD')
        return ip, port, period

    def get_threshold(self, type='threshold'):
        return self.config.get('threshold').get(type)


if __name__ == '__main__':
    config = Config()
    _ = config.get_ip('h1')
    _ = config.get_ip('h2')
    print(config.get_port('ftp'))
    print(config.get_setting('duration'))

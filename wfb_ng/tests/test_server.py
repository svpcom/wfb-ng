from twisted.internet import defer
from twisted.trial import unittest

from .. import server
from ..conf import settings


class InitWlansTestCase(unittest.TestCase):
    def setUp(self):
        self.cmds = []
        self.patch(settings.common, 'set_nm_unmanaged', False)
        self.patch(settings.common, 'wifi_channel', 165)

    def init(self, iw_info):
        def _call(*args, **kwargs):
            self.cmds.append(' '.join(args))
            return defer.succeed(iw_info if args[-1] == 'info' else b'')

        self.patch(server, 'call_and_check_rc', _call)
        self.successResultOf(server.init_wlans(20, ['wlan0']))

    def test_monitor_card_is_up_before_channel_set(self):
        self.init(b'type monitor')
        self.assertNotIn('ip link set wlan0 down', self.cmds)
        self.assertLess(self.cmds.index('ip link set wlan0 up'),
                        self.cmds.index('iw dev wlan0 set channel 165 HT20'))

    def test_managed_card_is_set_to_monitor_while_down(self):
        self.init(b'type managed')
        i = self.cmds.index('ip link set wlan0 down')
        self.assertEqual(self.cmds[i:i + 3], ['ip link set wlan0 down',
                                              'iw dev wlan0 set monitor otherbss',
                                              'ip link set wlan0 up'])

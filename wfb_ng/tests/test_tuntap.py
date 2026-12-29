#!/usr/bin/env python
# -*- coding: utf-8 -*-

# Copyright (C) 2019-2026 Vasily Evseenko <svpcom@p2ptech.org>

#
#   This program is free software; you can redistribute it and/or modify
#   it under the terms of the GNU General Public License as published by
#   the Free Software Foundation; version 3.
#
#   This program is distributed in the hope that it will be useful,
#   but WITHOUT ANY WARRANTY; without even the implied warranty of
#   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#   GNU General Public License for more details.
#
#   You should have received a copy of the GNU General Public License along
#   with this program; if not, write to the Free Software Foundation, Inc.,
#   51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
#

import os
import re
import signal
import socket
import subprocess
import time
from twisted import version as twisted_version
from twisted.python import log
from twisted.trial import unittest
from twisted.internet import reactor, defer
from twisted.internet.utils import getProcessOutputAndValue
from incremental import Version
from ..tuntap import TUNTAPTransport, TUNTAPProtocol
from ..common import df_sleep


test_script="""\
set -e
trap 'ip netns delete tuntest' EXIT
ip netns add tuntest
ip link set tuntest2 netns tuntest
ip netns exec tuntest bash -c "ifconfig tuntest2 up 192.168.77.2/24 && ping -c1 -I tuntest2 192.168.77.1"
"""

arch = os.uname().machine
bad_arch = ("mips64", "s390x", "ppc64le")

class TUNTAPTestCase(unittest.TestCase):
    if os.geteuid() != 0 or not os.path.exists('/dev/net/tun') \
       or arch in bad_arch \
       or twisted_version < Version("Twisted", 19, 7, 0):
        skip = "Root requires or system is incompatible"

    @defer.inlineCallbacks
    def setUp(self):
        self.p1 = TUNTAPProtocol(mtu=1400)
        self.p2 = TUNTAPProtocol(mtu=1400)
        self.p1.peer = self.p2
        self.p2.peer = self.p1
        self.ep1 = TUNTAPTransport(reactor, self.p1, 'tuntest1', '192.168.77.1/24', mtu=1400)
        yield self.ep1.setup()
        self.ep2 = TUNTAPTransport(reactor, self.p2, 'tuntest2', '192.168.77.2/24', mtu=1400)
        yield self.ep2.setup()

    def tearDown(self):
        self.ep1.loseConnection()
        self.ep2.loseConnection()
        self.p1._cleanup()
        self.p2._cleanup()

    def test_tuntap(self):
        def _got_rc(x):
            (out, err, code) = x
            log.msg(out.decode('utf-8'))
            log.msg(err.decode('utf-8'))
            self.assertEqual(code, 0)

        return getProcessOutputAndValue('bash', env=os.environ, stdinBytes=test_script.encode())\
            .addCallback(_got_rc)


class TunUndeliveredTestCase(unittest.TestCase):
    if os.geteuid() != 0 or not os.path.exists('/dev/net/tun'):
        skip = "Root requires"

    def run_tun(self, seconds, sig):
        """Send 24 packets while nothing listens to the stream and return the batches that wfb_tun has reported."""

        bindir = os.path.join(os.path.dirname(__file__), '../..')
        name = 'tunlost%d' % (os.getpid() % 10000,)
        p = subprocess.Popen([os.path.join(bindir, 'wfb_tun'), '-t', name, '-a', '192.168.78.1/24',
                              '-T', '0', '-P', '0', '-U', name], stderr=subprocess.PIPE)
        self.addCleanup(p.stderr.close)

        try:
            for _ in range(100):
                # not every link: under qemu-user iproute2 5.5 exits with 1 on eth0 of a docker container
                if subprocess.check_output(['ip', 'addr', 'show', 'to', '192.168.78.1']):
                    break
                time.sleep(0.05)

            # the kernel sends packets of IPv6 by itself, and each of them is one more loss
            with open('/proc/sys/net/ipv6/conf/%s/disable_ipv6' % (name,), 'w') as f:
                f.write('1')

            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                for _ in range(24):
                    s.sendto(b'x' * 100, ('192.168.78.2', 9))

            time.sleep(seconds)
        finally:
            p.send_signal(sig)
            err = p.communicate(timeout=5)[1].decode()

        return [int(n) for n in re.findall(r'data: ([0-9]+) batches not delivered', err)]

    def test_all_losses_are_reported_without_another_one(self):
        counts = self.run_tun(1.5, signal.SIGKILL)
        self.assertGreaterEqual(sum(counts), 24)
        self.assertLessEqual(len(counts), 3)

    def test_stop_reports_the_rest(self):
        self.assertGreaterEqual(sum(self.run_tun(0.2, signal.SIGTERM)), 24)


class TUNTAPProtocolTestCase(unittest.TestCase):
    def test_the_keepalive_runs_only_while_the_tun_is_up(self):
        # a start that failed before the tun came up, and a tun gone down, leave no timer behind
        p = TUNTAPProtocol(mtu=1400)
        self.assertFalse(p.lc.running)
        p.makeConnection(None)
        self.assertTrue(p.lc.running)
        p.connectionLost(None)
        self.assertFalse(p.lc.running)

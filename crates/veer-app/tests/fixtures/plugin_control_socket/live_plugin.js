// The live socket, UDP and L2 sequence (plugin_control_socket::live_tests
// and tests/gocompat/plugin_control_socket_live_test.go.txt): one action
// runs every step against the real transports and stores what each step
// returned or threw. The harness provides loopback, the veth pair
// lv0 (02:00:00:00:00:a0) / lv1 (02:00:00:00:00:a1), a UDP echo server on
// 127.0.0.1:47004 and an L2 responder on lv1 for ethertype 0x88b5.
exports.onAction = function (ctx) {
  var trace = [];
  var saved = {};
  function step(op, fn) {
    try {
      var result = fn();
      trace.push({op: op, result: result === undefined ? 'undefined' : result});
      return result;
    } catch (e) {
      trace.push({op: op, error: String(e && e.message !== undefined ? e.message : e)});
      return null;
    }
  }
  var tcpListen = {network: 'tcp4', interface: 'lo', local_ip: '127.0.0.1', local_port: 47002};
  var listener = step('tcp.listen', function () { return net.socket.listen(tcpListen); });
  step('tcp.listen.duplicate', function () { return net.socket.listen(tcpListen); });
  step('tcp.listen.no_port', function () { return net.socket.listen({network: 'tcp4', interface: 'lo', local_ip: '127.0.0.1'}); });
  step('tcp.accept.timeout', function () { return net.socket.accept({handle: listener.handle, timeout_ms: 20}); });
  var client = step('tcp.open', function () {
    return net.socket.open({network: 'tcp4', interface: 'lo', remote_ip: '127.0.0.1', remote_port: 47002, timeout_ms: 1000, keepalive_ms: 15000, no_delay: true});
  });
  var server = step('tcp.accept', function () { return net.socket.accept({handle: listener.handle, timeout_ms: 1000}); });
  step('tcp.write', function () { return net.socket.write({handle: client.handle, payload_hex: '01020304', timeout_ms: 1000}); });
  step('tcp.read.partial', function () { return net.socket.read({handle: server.handle, max_bytes: 2, timeout_ms: 1000}); });
  step('tcp.read.rest', function () { return net.socket.read({handle: server.handle, max_bytes: 64, timeout_ms: 1000}); });
  step('tcp.read.timeout', function () { return net.socket.read({handle: server.handle, max_bytes: 64, timeout_ms: 20}); });
  step('tcp.write.back', function () { return net.socket.write({handle: server.handle, payload_hex: 'aabbcc', timeout_ms: 1000}); });
  step('tcp.read.client', function () { return net.socket.read({handle: client.handle, max_bytes: 64, timeout_ms: 1000}); });
  step('tcp.read.bad_max', function () { return net.socket.read({handle: client.handle, max_bytes: 0, timeout_ms: 10}); });
  step('tcp.write.bad_hex', function () { return net.socket.write({handle: client.handle, payload_hex: 'zz'}); });
  step('tcp.status.client', function () { return net.socket.status({handle: client.handle}); });
  step('tcp.status.server', function () { return net.socket.status({handle: server.handle}); });
  step('tcp.status.listener', function () { return net.socket.status({handle: listener.handle}); });
  step('tcp.list', function () {
    var items = net.socket.list();
    return {count: items.length, kinds: items.map(function (item) { return item.kind + '/' + item.network + '/' + item.state; }).sort()};
  });
  step('tcp.accept.not_listener', function () { return net.socket.accept({handle: client.handle, timeout_ms: 10}); });
  step('tcp.close.server', function () { return net.socket.close({handle: server.handle}); });
  step('tcp.read.eof', function () { return net.socket.read({handle: client.handle, max_bytes: 8, timeout_ms: 1000}); });
  step('tcp.close.again', function () { return net.socket.close({handle: server.handle}); });
  step('tcp.status.closed', function () { return net.socket.status({handle: server.handle}); });
  step('tcp.open.refused', function () {
    return net.socket.open({network: 'tcp4', interface: 'lo', remote_ip: '127.0.0.1', remote_port: 47009, timeout_ms: 1000});
  });
  step('tcp.open.undeclared', function () {
    return net.socket.open({network: 'tcp4', interface: 'eth9', remote_ip: '127.0.0.1', remote_port: 47002, timeout_ms: 100});
  });
  step('tcp.open.bad_network', function () {
    return net.socket.open({network: 'sctp', interface: 'lo', remote_ip: '127.0.0.1', remote_port: 47002});
  });
  step('tcp.open.family', function () {
    return net.socket.open({network: 'tcp6', interface: 'lo', remote_ip: '127.0.0.1', remote_port: 47002});
  });
  step('tcp.close.client', function () { return net.socket.close({handle: client.handle}); });
  step('tcp.close.listener', function () { return net.socket.close({handle: listener.handle}); });

  var packet = step('udp.listen', function () { return net.socket.listen({network: 'udp4', interface: 'lo', local_ip: '127.0.0.1', local_port: 47003}); });
  var udpClient = step('udp.open', function () { return net.socket.open({network: 'udp4', interface: 'lo', remote_ip: '127.0.0.1', remote_port: 47003}); });
  step('udp.write', function () { return net.socket.write({handle: udpClient.handle, payload_hex: 'aabb'}); });
  var datagram = step('udp.read.server', function () { return net.socket.read({handle: packet.handle, max_bytes: 64, timeout_ms: 1000}); });
  step('udp.write.reply', function () {
    return net.socket.write({handle: packet.handle, payload_hex: 'cc', remote_ip: datagram.remote_ip, remote_port: datagram.remote_port});
  });
  step('udp.write.no_remote', function () { return net.socket.write({handle: packet.handle, payload_hex: 'cc'}); });
  step('udp.read.client', function () { return net.socket.read({handle: udpClient.handle, max_bytes: 64, timeout_ms: 1000}); });
  step('udp.read.timeout', function () { return net.socket.read({handle: udpClient.handle, max_bytes: 64, timeout_ms: 20}); });
  step('udp.send', function () { return net.udp.send({interface: 'lo', remote_ip: '127.0.0.1', remote_port: 47003, payload_hex: 'dd'}); });
  step('udp.read.sent', function () { return net.socket.read({handle: packet.handle, max_bytes: 64, timeout_ms: 1000}); });
  step('udp.exchange', function () {
    return net.udp.exchange({interface: 'lo', remote_ip: '127.0.0.1', remote_port: 47004, payload_hex: 'ee01', timeout_ms: 1000});
  });
  step('udp.exchange.timeout', function () {
    return net.udp.exchange({interface: 'lo', remote_ip: '127.0.0.1', remote_port: 47009, payload_hex: 'ee02', timeout_ms: 50});
  });
  step('udp.recv.timeout', function () { return net.udp.recv({interface: 'lo', local_ip: '127.0.0.1', local_port: 47005, timeout_ms: 20}); });
  step('udp.send.remote_denied', function () { return net.udp.send({interface: 'lo', remote_ip: '192.0.2.1', remote_port: 47003, payload_hex: 'dd'}); });
  step('udp.status', function () { return net.socket.status({handle: packet.handle}); });
  step('udp.close.client', function () { return net.socket.close({handle: udpClient.handle}); });
  step('udp.close.packet', function () { return net.socket.close({handle: packet.handle}); });

  step('l2.exchange', function () {
    return net.l2.exchange({interface: 'lv0', dst_mac: '02:00:00:00:00:a1', ethertype: 0x88b5, payload: '0102030405', timeout_ms: 1000});
  });
  step('l2.exchange.filtered', function () {
    return net.l2.exchange({interface: 'lv0', dst_mac: '02:00:00:00:00:a1', ethertype: 0x88b5, payload: '0607', recv_src_mac: '02:00:00:00:00:ff', timeout_ms: 100});
  });
  step('l2.send', function () { return net.l2.send({interface: 'lv0', dst_mac: 'ff:ff:ff:ff:ff:ff', ethertype: 0x88b6, payload: '0809'}); });
  step('l2.recv.timeout', function () { return net.l2.recv({interface: 'lv0', ethertype: 0x88b6, timeout_ms: 20}); });
  step('l2.recv.bad_max', function () { return net.l2.recv({interface: 'lv0', ethertype: 0x88b6, max_bytes: 10, timeout_ms: 20}); });
  step('l2.send.missing', function () { return net.l2.send({interface: 'lv9', dst_mac: 'ff:ff:ff:ff:ff:ff', ethertype: 0x88b6, payload: '00'}); });
  step('l2.send.bad_mac', function () { return net.l2.send({interface: 'lv0', dst_mac: 'nope', ethertype: 0x88b6}); });
  step('l2.exchangeMany', function () {
    return net.l2.exchangeMany({interface: 'lv0', dst_mac: '02:00:00:00:00:a1', ethertype: 0x88b5, payload: '0a', max_frames: 4, timeout_ms: 200});
  });
  kv.set('trace', {steps: trace});
};

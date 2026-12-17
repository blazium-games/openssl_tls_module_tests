extends AutoworkTest

var _key_a: CryptoKey
var _cert_a: X509Certificate
var _key_b: CryptoKey
var _cert_b: X509Certificate

var _udp_peers: Array[PacketPeerUDP] = []
var _dtls_peers: Array[PacketPeerDTLS] = []


func _before_all() -> void:
	var crypto := Crypto.new()
	_key_a = crypto.generate_rsa(2048)
	_cert_a = crypto.generate_self_signed_certificate(
		_key_a,
		"CN=localhost,O=Blazium,C=US",
		"20240101000000",
		"20340101000000"
	)
	_key_b = crypto.generate_rsa(2048)
	_cert_b = crypto.generate_self_signed_certificate(
		_key_b,
		"CN=other.invalid,O=Untrusted,C=US",
		"20240101000000",
		"20340101000000"
	)


func _after_each() -> void:
	for dtls in _dtls_peers:
		if dtls != null:
			dtls.disconnect_from_peer()
	_dtls_peers.clear()

	for udp in _udp_peers:
		if udp != null:
			udp.close()
	_udp_peers.clear()


func _open_udp_pair() -> Array:
	var client_udp := PacketPeerUDP.new()
	var server_udp := PacketPeerUDP.new()
	_udp_peers.append(client_udp)
	_udp_peers.append(server_udp)

	assert_eq(client_udp.bind(0, "127.0.0.1"), OK)
	assert_eq(server_udp.bind(0, "127.0.0.1"), OK)
	var client_port := client_udp.get_local_port()
	var server_port := server_udp.get_local_port()
	assert_gt(client_port, 0)
	assert_gt(server_port, 0)

	assert_eq(client_udp.connect_to_host("127.0.0.1", server_port), OK)
	assert_eq(server_udp.connect_to_host("127.0.0.1", client_port), OK)
	assert_true(client_udp.is_socket_connected())
	assert_true(server_udp.is_socket_connected())
	return [client_udp, server_udp]


func _drive_dtls_handshake(client_dtls: PacketPeerDTLS, server_dtls: PacketPeerDTLS, max_iters: int = 150) -> bool:
	for _i in range(max_iters):
		client_dtls.poll()
		server_dtls.poll()
		var cs := client_dtls.get_status()
		var ss := server_dtls.get_status()
		if cs == PacketPeerDTLS.STATUS_CONNECTED and ss == PacketPeerDTLS.STATUS_CONNECTED:
			return true
		if cs >= PacketPeerDTLS.STATUS_ERROR or ss >= PacketPeerDTLS.STATUS_ERROR:
			return false
		OS.delay_msec(10)
	return client_dtls.get_status() == PacketPeerDTLS.STATUS_CONNECTED and server_dtls.get_status() == PacketPeerDTLS.STATUS_CONNECTED


func _dtls_recv_packet(receiver: PacketPeerDTLS, sender: PacketPeerDTLS, max_iters: int = 80) -> PackedByteArray:
	for _i in range(max_iters):
		sender.poll()
		receiver.poll()
		var pkt := receiver.get_packet()
		if receiver.get_packet_error() == OK and pkt.size() > 0:
			return pkt
		OS.delay_msec(10)
	return PackedByteArray()


func test_dtls_initial_status_and_invalid_setup() -> void:
	var peer := PacketPeerDTLS.new()
	assert_eq(peer.get_status(), PacketPeerDTLS.STATUS_DISCONNECTED)

	var srv := DTLSServer.new()
	assert_eq(srv.setup(null), ERR_INVALID_PARAMETER)
	assert_eq(srv.setup(TLSOptions.client(_cert_a)), ERR_INVALID_PARAMETER)

	assert_eq(srv.setup(TLSOptions.server(_key_a, _cert_a)), OK)
	var unconnected := PacketPeerUDP.new()
	_udp_peers.append(unconnected)
	var rejected := srv.take_connection(unconnected)
	assert_true(rejected == null or rejected.get_status() == PacketPeerDTLS.STATUS_DISCONNECTED, "take_connection must reject unconnected UDP peer")


func test_dtls_handshake_and_bidirectional_packets() -> void:
	var pair := _open_udp_pair()
	var client_udp: PacketPeerUDP = pair[0]
	var server_udp: PacketPeerUDP = pair[1]

	var dtls_server := DTLSServer.new()
	assert_eq(dtls_server.setup(TLSOptions.server(_key_a, _cert_a)), OK)
	var server_dtls := dtls_server.take_connection(server_udp)
	assert_not_null(server_dtls, "DTLSServer.take_connection should return a PacketPeerDTLS")
	_dtls_peers.append(server_dtls)

	var client_dtls := PacketPeerDTLS.new()
	_dtls_peers.append(client_dtls)
	assert_eq(client_dtls.connect_to_peer(client_udp, "localhost", TLSOptions.client(_cert_a, "localhost")), OK)
	assert_true(_drive_dtls_handshake(client_dtls, server_dtls), "DTLS loopback handshake should succeed")
	assert_eq(client_dtls.get_status(), PacketPeerDTLS.STATUS_CONNECTED)
	assert_eq(server_dtls.get_status(), PacketPeerDTLS.STATUS_CONNECTED)

	for i in range(3):
		var c2s := ("dtls-client-pkt-%d" % i).to_utf8_buffer()
		assert_eq(client_dtls.put_packet(c2s), OK)
		assert_eq(_dtls_recv_packet(server_dtls, client_dtls), c2s)

		var s2c := ("dtls-server-pkt-%d" % i).to_utf8_buffer()
		assert_eq(server_dtls.put_packet(s2c), OK)
		assert_eq(_dtls_recv_packet(client_dtls, server_dtls), s2c)


func test_dtls_rejects_untrusted_certificate() -> void:
	var pair := _open_udp_pair()
	var dtls_server := DTLSServer.new()
	assert_eq(dtls_server.setup(TLSOptions.server(_key_a, _cert_a)), OK)
	var server_dtls := dtls_server.take_connection(pair[1])
	assert_not_null(server_dtls)
	_dtls_peers.append(server_dtls)

	var client_dtls := PacketPeerDTLS.new()
	_dtls_peers.append(client_dtls)
	client_dtls.connect_to_peer(pair[0], "localhost", TLSOptions.client(_cert_b, "localhost"))
	assert_false(_drive_dtls_handshake(client_dtls, server_dtls))
	assert_eq(client_dtls.get_status(), PacketPeerDTLS.STATUS_ERROR, "DTLS must reject untrusted certificate")


func test_dtls_rejects_hostname_mismatch() -> void:
	var pair := _open_udp_pair()
	var dtls_server := DTLSServer.new()
	assert_eq(dtls_server.setup(TLSOptions.server(_key_a, _cert_a)), OK)
	var server_dtls := dtls_server.take_connection(pair[1])
	assert_not_null(server_dtls)
	_dtls_peers.append(server_dtls)

	var client_dtls := PacketPeerDTLS.new()
	_dtls_peers.append(client_dtls)
	client_dtls.connect_to_peer(pair[0], "wrong.example.com", TLSOptions.client(_cert_a))
	assert_false(_drive_dtls_handshake(client_dtls, server_dtls))
	assert_eq(
		client_dtls.get_status(),
		PacketPeerDTLS.STATUS_ERROR_HOSTNAME_MISMATCH,
		"DTLS must reject mismatched CN with STATUS_ERROR_HOSTNAME_MISMATCH"
	)


func test_dtls_clean_disconnect_and_teardown() -> void:
	var pair := _open_udp_pair()
	var dtls_server := DTLSServer.new()
	assert_eq(dtls_server.setup(TLSOptions.server(_key_a, _cert_a)), OK)
	var server_dtls := dtls_server.take_connection(pair[1])
	_dtls_peers.append(server_dtls)

	var client_dtls := PacketPeerDTLS.new()
	_dtls_peers.append(client_dtls)
	assert_eq(client_dtls.connect_to_peer(pair[0], "localhost", TLSOptions.client(_cert_a, "localhost")), OK)
	assert_true(_drive_dtls_handshake(client_dtls, server_dtls))

	client_dtls.disconnect_from_peer()
	assert_eq(client_dtls.get_status(), PacketPeerDTLS.STATUS_DISCONNECTED)
	client_dtls.disconnect_from_peer()
	assert_eq(client_dtls.get_status(), PacketPeerDTLS.STATUS_DISCONNECTED)

	server_dtls.disconnect_from_peer()
	assert_eq(server_dtls.get_status(), PacketPeerDTLS.STATUS_DISCONNECTED)

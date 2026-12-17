extends AutoworkTest

var _key_a: CryptoKey
var _cert_a: X509Certificate
var _key_b: CryptoKey
var _cert_b: X509Certificate

var _tcp_servers: Array[TCPServer] = []
var _tcp_peers: Array[StreamPeerTCP] = []
var _tls_peers: Array[StreamPeerTLS] = []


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
	for tls in _tls_peers:
		if tls != null:
			tls.disconnect_from_stream()
	_tls_peers.clear()

	for tcp in _tcp_peers:
		if tcp != null:
			tcp.disconnect_from_host()
	_tcp_peers.clear()

	for srv in _tcp_servers:
		if srv != null:
			srv.stop()
	_tcp_servers.clear()


func _open_tcp_pair() -> Array:
	var server := TCPServer.new()
	_tcp_servers.append(server)
	assert_eq(server.listen(0, "127.0.0.1"), OK)
	var port := server.get_local_port()

	var client_tcp := StreamPeerTCP.new()
	_tcp_peers.append(client_tcp)
	assert_eq(client_tcp.connect_to_host("127.0.0.1", port), OK)

	var server_tcp: StreamPeerTCP = null
	for _i in range(200):
		client_tcp.poll()
		if server_tcp == null and server.is_connection_available():
			server_tcp = server.take_connection()
			_tcp_peers.append(server_tcp)
		if server_tcp != null:
			server_tcp.poll()
			if client_tcp.get_status() == StreamPeerTCP.STATUS_CONNECTED and server_tcp.get_status() == StreamPeerTCP.STATUS_CONNECTED:
				break
		OS.delay_msec(5)

	assert_not_null(server_tcp)
	client_tcp.set_no_delay(true)
	server_tcp.set_no_delay(true)
	return [client_tcp, server_tcp]


func _drive_until_settled(client_tls: StreamPeerTLS, server_tls: StreamPeerTLS, max_iters: int = 200) -> void:
	for _i in range(max_iters):
		if client_tls.get_status() == StreamPeerTLS.STATUS_HANDSHAKING:
			client_tls.poll()
		if server_tls.get_status() == StreamPeerTLS.STATUS_HANDSHAKING:
			server_tls.poll()
		var cs := client_tls.get_status()
		var ss := server_tls.get_status()
		if cs != StreamPeerTLS.STATUS_HANDSHAKING and ss != StreamPeerTLS.STATUS_HANDSHAKING:
			return
		if cs >= StreamPeerTLS.STATUS_ERROR:
			return
		OS.delay_msec(5)


func test_rejects_untrusted_certificate() -> void:
	var pair := _open_tcp_pair()
	var client_tls := StreamPeerTLS.new()
	var server_tls := StreamPeerTLS.new()
	_tls_peers.append(client_tls)
	_tls_peers.append(server_tls)

	assert_eq(server_tls.accept_stream(pair[1], TLSOptions.server(_key_a, _cert_a)), OK)
	# Client only trusts cert_b, which did not sign cert_a.
	client_tls.connect_to_stream(pair[0], "localhost", TLSOptions.client(_cert_b, "localhost"))
	_drive_until_settled(client_tls, server_tls)

	assert_eq(client_tls.get_status(), StreamPeerTLS.STATUS_ERROR, "Untrusted certificate must fail with STATUS_ERROR")


func test_rejects_hostname_mismatch() -> void:
	var pair := _open_tcp_pair()
	var client_tls := StreamPeerTLS.new()
	var server_tls := StreamPeerTLS.new()
	_tls_peers.append(client_tls)
	_tls_peers.append(server_tls)

	assert_eq(server_tls.accept_stream(pair[1], TLSOptions.server(_key_a, _cert_a)), OK)
	# Cert CN is localhost, but client validates against wrong.example.com.
	client_tls.connect_to_stream(pair[0], "wrong.example.com", TLSOptions.client(_cert_a))
	_drive_until_settled(client_tls, server_tls)

	assert_eq(
		client_tls.get_status(),
		StreamPeerTLS.STATUS_ERROR_HOSTNAME_MISMATCH,
		"Mismatched CN must fail with STATUS_ERROR_HOSTNAME_MISMATCH"
	)


func test_common_name_override_accepts_matching_cert() -> void:
	var pair := _open_tcp_pair()
	var client_tls := StreamPeerTLS.new()
	var server_tls := StreamPeerTLS.new()
	_tls_peers.append(client_tls)
	_tls_peers.append(server_tls)

	assert_eq(server_tls.accept_stream(pair[1], TLSOptions.server(_key_a, _cert_a)), OK)
	# Hostname passed to connect_to_stream differs, but common_name_override matches CN=localhost.
	assert_eq(client_tls.connect_to_stream(pair[0], "alias.local", TLSOptions.client(_cert_a, "localhost")), OK)
	_drive_until_settled(client_tls, server_tls)

	assert_eq(client_tls.get_status(), StreamPeerTLS.STATUS_CONNECTED)
	assert_eq(server_tls.get_status(), StreamPeerTLS.STATUS_CONNECTED)


func test_invalid_stream_and_options_rejected() -> void:
	var tls := StreamPeerTLS.new()
	assert_eq(tls.connect_to_stream(null, "localhost", TLSOptions.client(_cert_a)), ERR_INVALID_PARAMETER)
	assert_eq(tls.accept_stream(null, TLSOptions.server(_key_a, _cert_a)), ERR_INVALID_PARAMETER)

	var pair := _open_tcp_pair()
	assert_eq(tls.accept_stream(pair[1], TLSOptions.client(_cert_a)), ERR_INVALID_PARAMETER)
	assert_eq(tls.accept_stream(pair[1], null), ERR_INVALID_PARAMETER)

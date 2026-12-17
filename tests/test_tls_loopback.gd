extends AutoworkTest

var _key: CryptoKey
var _cert: X509Certificate

var _tcp_servers: Array[TCPServer] = []
var _tcp_peers: Array[StreamPeerTCP] = []
var _tls_peers: Array[StreamPeerTLS] = []


func _before_all() -> void:
	var crypto := Crypto.new()
	_key = crypto.generate_rsa(2048)
	_cert = crypto.generate_self_signed_certificate(
		_key,
		"CN=localhost,O=Blazium,C=US",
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
	assert_eq(server.listen(0, "127.0.0.1"), OK, "TCPServer should bind ephemeral loopback port")
	var port := server.get_local_port()
	assert_gt(port, 0)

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

	assert_not_null(server_tcp, "TCPServer should accept loopback client")
	assert_eq(client_tcp.get_status(), StreamPeerTCP.STATUS_CONNECTED)
	assert_eq(server_tcp.get_status(), StreamPeerTCP.STATUS_CONNECTED)
	client_tcp.set_no_delay(true)
	server_tcp.set_no_delay(true)
	return [client_tcp, server_tcp]


func _drive_tls_handshake(client_tls: StreamPeerTLS, server_tls: StreamPeerTLS, max_iters: int = 200) -> bool:
	for _i in range(max_iters):
		client_tls.poll()
		server_tls.poll()
		var cs := client_tls.get_status()
		var ss := server_tls.get_status()
		if cs == StreamPeerTLS.STATUS_CONNECTED and ss == StreamPeerTLS.STATUS_CONNECTED:
			return true
		if cs >= StreamPeerTLS.STATUS_ERROR or ss >= StreamPeerTLS.STATUS_ERROR:
			return false
		OS.delay_msec(5)
	return client_tls.get_status() == StreamPeerTLS.STATUS_CONNECTED and server_tls.get_status() == StreamPeerTLS.STATUS_CONNECTED


func _tls_read_exact(reader: StreamPeerTLS, writer: StreamPeerTLS, expected_len: int, max_iters: int = 200) -> PackedByteArray:
	var out := PackedByteArray()
	for _i in range(max_iters):
		if writer.get_status() == StreamPeerTLS.STATUS_CONNECTED:
			writer.poll()
		if reader.get_status() != StreamPeerTLS.STATUS_CONNECTED:
			break
		reader.poll()
		var remaining := expected_len - out.size()
		if remaining <= 0:
			break
		var res := reader.get_partial_data(remaining)
		if int(res[0]) == OK:
			var chunk: PackedByteArray = res[1]
			if chunk.size() > 0:
				out.append_array(chunk)
				if out.size() >= expected_len:
					break
		OS.delay_msec(5)
	return out


func test_initial_status_disconnected() -> void:
	var tls := StreamPeerTLS.new()
	assert_eq(tls.get_status(), StreamPeerTLS.STATUS_DISCONNECTED)
	assert_null(tls.get_stream())


func test_tls_handshake_and_bidirectional_payload() -> void:
	var pair := _open_tcp_pair()
	var client_tcp: StreamPeerTCP = pair[0]
	var server_tcp: StreamPeerTCP = pair[1]

	var client_tls := StreamPeerTLS.new()
	var server_tls := StreamPeerTLS.new()
	_tls_peers.append(client_tls)
	_tls_peers.append(server_tls)

	var server_opts := TLSOptions.server(_key, _cert)
	var client_opts := TLSOptions.client(_cert, "localhost")

	assert_eq(server_tls.accept_stream(server_tcp, server_opts), OK)
	assert_eq(client_tls.connect_to_stream(client_tcp, "localhost", client_opts), OK)
	assert_true(_drive_tls_handshake(client_tls, server_tls), "TLS loopback handshake should succeed")
	assert_eq(client_tls.get_status(), StreamPeerTLS.STATUS_CONNECTED)
	assert_eq(server_tls.get_status(), StreamPeerTLS.STATUS_CONNECTED)
	assert_eq(client_tls.get_stream(), client_tcp)
	assert_eq(server_tls.get_stream(), server_tcp)

	var c2s := "hello from openssl tls client".to_utf8_buffer()
	assert_eq(client_tls.put_data(c2s), OK)
	var got_on_server := _tls_read_exact(server_tls, client_tls, c2s.size())
	assert_eq(got_on_server, c2s, "Server should receive exact client payload")

	var s2c := "hello from openssl tls server".to_utf8_buffer()
	assert_eq(server_tls.put_data(s2c), OK)
	var got_on_client := _tls_read_exact(client_tls, server_tls, s2c.size())
	assert_eq(got_on_client, s2c, "Client should receive exact server payload")


func test_tls_large_multirecord_transfer() -> void:
	var pair := _open_tcp_pair()
	var client_tcp: StreamPeerTCP = pair[0]
	var server_tcp: StreamPeerTCP = pair[1]

	var client_tls := StreamPeerTLS.new()
	var server_tls := StreamPeerTLS.new()
	_tls_peers.append(client_tls)
	_tls_peers.append(server_tls)

	assert_eq(server_tls.accept_stream(server_tcp, TLSOptions.server(_key, _cert)), OK)
	assert_eq(client_tls.connect_to_stream(client_tcp, "localhost", TLSOptions.client(_cert, "localhost")), OK)
	assert_true(_drive_tls_handshake(client_tls, server_tls))

	var payload_size := 65536
	var payload := PackedByteArray()
	payload.resize(payload_size)
	for i in range(payload_size):
		payload[i] = (i * 31 + 17) % 256

	var sent := 0
	var received := PackedByteArray()
	var chunk_size := 4096

	for _i in range(400):
		if sent < payload_size:
			var end_idx := mini(sent + chunk_size, payload_size)
			var slice := payload.slice(sent, end_idx)
			var put_res := client_tls.put_partial_data(slice)
			assert_eq(int(put_res[0]), OK)
			sent += int(put_res[1])

		server_tls.poll()
		var get_res := server_tls.get_partial_data(8192)
		if int(get_res[0]) == OK:
			var chunk: PackedByteArray = get_res[1]
			if chunk.size() > 0:
				received.append_array(chunk)

		if sent >= payload_size and received.size() >= payload_size:
			break
		OS.delay_msec(2)

	assert_eq(sent, payload_size, "Should send full 64 KiB payload")
	assert_eq(received.size(), payload_size, "Should receive full 64 KiB payload")
	assert_eq(received, payload, "Large multi-record TLS transfer should match byte-for-byte")


func test_tls_client_unsafe_connects_without_ca() -> void:
	var pair := _open_tcp_pair()
	var client_tcp: StreamPeerTCP = pair[0]
	var server_tcp: StreamPeerTCP = pair[1]

	var client_tls := StreamPeerTLS.new()
	var server_tls := StreamPeerTLS.new()
	_tls_peers.append(client_tls)
	_tls_peers.append(server_tls)

	assert_eq(server_tls.accept_stream(server_tcp, TLSOptions.server(_key, _cert)), OK)
	assert_eq(client_tls.connect_to_stream(client_tcp, "ignored.host", TLSOptions.client_unsafe()), OK)
	assert_true(_drive_tls_handshake(client_tls, server_tls), "client_unsafe should connect to self-signed server")

	var msg := "unsafe-ok".to_utf8_buffer()
	assert_eq(client_tls.put_data(msg), OK)
	assert_eq(_tls_read_exact(server_tls, client_tls, msg.size()), msg)


func test_tls_clean_disconnect_and_teardown() -> void:
	var pair := _open_tcp_pair()
	var client_tcp: StreamPeerTCP = pair[0]
	var server_tcp: StreamPeerTCP = pair[1]

	var client_tls := StreamPeerTLS.new()
	var server_tls := StreamPeerTLS.new()
	_tls_peers.append(client_tls)
	_tls_peers.append(server_tls)

	assert_eq(server_tls.accept_stream(server_tcp, TLSOptions.server(_key, _cert)), OK)
	assert_eq(client_tls.connect_to_stream(client_tcp, "localhost", TLSOptions.client(_cert, "localhost")), OK)
	assert_true(_drive_tls_handshake(client_tls, server_tls))

	client_tls.disconnect_from_stream()
	assert_eq(client_tls.get_status(), StreamPeerTLS.STATUS_DISCONNECTED)
	assert_null(client_tls.get_stream())
	# Calling disconnect a second time must remain safe and idempotent.
	client_tls.disconnect_from_stream()
	assert_eq(client_tls.get_status(), StreamPeerTLS.STATUS_DISCONNECTED)

	client_tcp.disconnect_from_host()

	for _i in range(100):
		server_tcp.poll()
		if server_tls.get_status() == StreamPeerTLS.STATUS_CONNECTED:
			server_tls.poll()
			if server_tls.get_status() == StreamPeerTLS.STATUS_CONNECTED:
				server_tls.get_partial_data(16)
		if server_tls.get_status() == StreamPeerTLS.STATUS_DISCONNECTED:
			break
		OS.delay_msec(5)

	assert_eq(server_tls.get_status(), StreamPeerTLS.STATUS_DISCONNECTED, "Server should detect peer close cleanly")

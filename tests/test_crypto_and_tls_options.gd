extends AutoworkTest

var _temp_dir: String = ""


func _before_each() -> void:
	_temp_dir = OS.get_user_data_dir().path_join("aw_tls_crypto_%d" % Time.get_ticks_usec())
	DirAccess.make_dir_recursive_absolute(_temp_dir)


func _after_each() -> void:
	_remove_dir_recursive(_temp_dir)
	_temp_dir = ""


func _remove_dir_recursive(path: String) -> void:
	if path.is_empty() or not DirAccess.dir_exists_absolute(path):
		return
	var dir := DirAccess.open(path)
	if dir == null:
		return
	dir.list_dir_begin()
	var entry := dir.get_next()
	while not entry.is_empty():
		if entry != "." and entry != "..":
			var full := path.path_join(entry)
			if dir.current_is_dir():
				_remove_dir_recursive(full)
			else:
				DirAccess.remove_absolute(full)
		entry = dir.get_next()
	dir.list_dir_end()
	DirAccess.remove_absolute(path)


func test_tls_and_crypto_classes_registered() -> void:
	for cls_name in [
		"Crypto",
		"CryptoKey",
		"X509Certificate",
		"TLSOptions",
		"StreamPeerTLS",
		"PacketPeerDTLS",
		"DTLSServer",
	]:
		assert_true(ClassDB.class_exists(cls_name), "Class %s should exist in ClassDB" % cls_name)


func test_crypto_rsa_and_self_signed_x509_roundtrip() -> void:
	var crypto := Crypto.new()
	var rnd_a := crypto.generate_random_bytes(32)
	var rnd_b := crypto.generate_random_bytes(32)
	assert_eq(rnd_a.size(), 32)
	assert_ne(rnd_a, rnd_b, "Two random 32-byte buffers should differ")

	var key := crypto.generate_rsa(2048)
	assert_not_null(key, "RSA-2048 key generation should succeed")
	assert_false(key.is_public_only(), "Generated key should include private half")
	assert_string_contains(key.save_to_string(true), "BEGIN PUBLIC KEY")
	assert_string_contains(key.save_to_string(false), "PRIVATE KEY")

	var cert := crypto.generate_self_signed_certificate(
		key,
		"CN=localhost,O=Blazium,C=US",
		"20240101000000",
		"20340101000000"
	)
	assert_not_null(cert, "Self-signed X509 certificate generation should succeed")
	assert_string_contains(cert.save_to_string(), "BEGIN CERTIFICATE")

	var key_path := _temp_dir.path_join("server.key")
	var cert_path := _temp_dir.path_join("server.crt")
	assert_eq(key.save(key_path, false), OK)
	assert_eq(cert.save(cert_path), OK)

	var loaded_key := CryptoKey.new()
	assert_eq(loaded_key.load(key_path, false), OK)
	assert_false(loaded_key.is_public_only())

	var loaded_cert := X509Certificate.new()
	assert_eq(loaded_cert.load(cert_path), OK)
	assert_eq(loaded_cert.save_to_string(), cert.save_to_string())


func test_crypto_encrypt_sign_hmac_and_constant_time_compare() -> void:
	var crypto := Crypto.new()
	var key := crypto.generate_rsa(2048)
	var plaintext := "blazium-openssl-tls-payload".to_utf8_buffer()

	var ciphertext := crypto.encrypt(key, plaintext)
	assert_gt(ciphertext.size(), 0)
	assert_ne(ciphertext, plaintext)
	assert_eq(crypto.decrypt(key, ciphertext), plaintext)

	var digest := "blazium-sign-message".sha256_buffer()
	var sig := crypto.sign(HashingContext.HASH_SHA256, digest, key)
	assert_gt(sig.size(), 0)
	assert_true(crypto.verify(HashingContext.HASH_SHA256, digest, sig, key))

	var bad_digest := digest.duplicate()
	bad_digest[0] = (bad_digest[0] + 1) % 256
	assert_false(crypto.verify(HashingContext.HASH_SHA256, bad_digest, sig, key))

	var hmac_a := crypto.hmac_digest(HashingContext.HASH_SHA256, "secret".to_utf8_buffer(), plaintext)
	var hmac_b := crypto.hmac_digest(HashingContext.HASH_SHA256, "secret".to_utf8_buffer(), plaintext)
	var hmac_c := crypto.hmac_digest(HashingContext.HASH_SHA256, "other".to_utf8_buffer(), plaintext)
	assert_eq(hmac_a.size(), 32)
	assert_true(crypto.constant_time_compare(hmac_a, hmac_b))
	assert_false(crypto.constant_time_compare(hmac_a, hmac_c))


func test_tls_options_constructors_and_accessors() -> void:
	var crypto := Crypto.new()
	var key := crypto.generate_rsa(2048)
	var cert := crypto.generate_self_signed_certificate(
		key,
		"CN=localhost,O=Blazium,C=US",
		"20240101000000",
		"20340101000000"
	)

	var server_opts := TLSOptions.server(key, cert)
	assert_not_null(server_opts)
	assert_true(server_opts.is_server())
	assert_false(server_opts.is_unsafe_client())
	assert_eq(server_opts.get_private_key(), key)
	assert_eq(server_opts.get_own_certificate(), cert)

	var client_opts := TLSOptions.client(cert, "localhost")
	assert_not_null(client_opts)
	assert_false(client_opts.is_server())
	assert_false(client_opts.is_unsafe_client())
	assert_eq(client_opts.get_trusted_ca_chain(), cert)
	assert_eq(client_opts.get_common_name_override(), "localhost")

	var unsafe_opts := TLSOptions.client_unsafe(cert)
	assert_not_null(unsafe_opts)
	assert_false(unsafe_opts.is_server())
	assert_true(unsafe_opts.is_unsafe_client())
	assert_eq(unsafe_opts.get_trusted_ca_chain(), cert)

	var default_client := TLSOptions.client()
	assert_not_null(default_client)
	assert_false(default_client.is_server())
	assert_false(default_client.is_unsafe_client())
	assert_eq(default_client.get_common_name_override(), "")

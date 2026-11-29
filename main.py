import crypto_utils as cu

private_key = cu.load_or_create_private_key("private.key")
public_raw = cu.public_key_to_raw(private_key)

print("raw priv :", cu.to_hex(cu.private_key_to_raw(private_key)))
print("raw pub  :", cu.to_hex(public_raw))
print("address  :", cu.make_address(public_raw))

/* The few parts of libsodium and libxcrypt the family service uses. */
[CCode (cheader_filename = "sodium.h")]
namespace Sodium {
    [CCode (cname = "sodium_init")]
    public int init ();
    [CCode (cname = "randombytes_buf")]
    public void random_bytes ([CCode (array_length_type = "size_t")] uint8[] buffer);

    [CCode (cname = "crypto_sign_PUBLICKEYBYTES")]
    public const int SIGN_PUBLIC_BYTES;
    [CCode (cname = "crypto_sign_SECRETKEYBYTES")]
    public const int SIGN_SECRET_BYTES;
    [CCode (cname = "crypto_sign_BYTES")]
    public const int SIGNATURE_BYTES;
    [CCode (cname = "crypto_sign_keypair")]
    public int sign_keypair ([CCode (array_length = false)] uint8[] public_key, [CCode (array_length = false)] uint8[] secret_key);
    [CCode (cname = "crypto_sign_detached")]
    public int sign_detached ([CCode (array_length = false)] uint8[] signature, ulong* signature_length,
                              [CCode (array_length_type = "unsigned long long")] uint8[] message,
                              [CCode (array_length = false)] uint8[] secret_key);
    [CCode (cname = "crypto_sign_verify_detached")]
    public int sign_verify_detached ([CCode (array_length = false)] uint8[] signature,
                                     [CCode (array_length_type = "unsigned long long")] uint8[] message,
                                     [CCode (array_length = false)] uint8[] public_key);

    [CCode (cname = "crypto_box_PUBLICKEYBYTES")]
    public const int BOX_PUBLIC_BYTES;
    [CCode (cname = "crypto_box_SECRETKEYBYTES")]
    public const int BOX_SECRET_BYTES;
    [CCode (cname = "crypto_box_keypair")]
    public int box_keypair ([CCode (array_length = false)] uint8[] public_key, [CCode (array_length = false)] uint8[] secret_key);
    [CCode (cname = "crypto_box_NONCEBYTES")]
    public const int BOX_NONCE_BYTES;
    [CCode (cname = "crypto_box_MACBYTES")]
    public const int BOX_MAC_BYTES;
    [CCode (cname = "crypto_box_easy")]
    public int box ([CCode (array_length = false)] uint8[] sealed,
                    [CCode (array_length_type = "unsigned long long")] uint8[] message,
                    [CCode (array_length = false)] uint8[] nonce,
                    [CCode (array_length = false)] uint8[] public_key,
                    [CCode (array_length = false)] uint8[] secret_key);
    [CCode (cname = "crypto_box_open_easy")]
    public int box_open ([CCode (array_length = false)] uint8[] message,
                         [CCode (array_length_type = "unsigned long long")] uint8[] sealed,
                         [CCode (array_length = false)] uint8[] nonce,
                         [CCode (array_length = false)] uint8[] public_key,
                         [CCode (array_length = false)] uint8[] secret_key);
}

[CCode (cheader_filename = "crypt.h")]
namespace Crypt {
    /* With no prefix and no random bytes: the system's preferred hash (yescrypt) and fresh salt. */
    [CCode (cname = "crypt_gensalt")]
    public unowned string? gensalt (string? prefix, ulong count, void* random_bytes, int size);
    [CCode (cname = "crypt")]
    public unowned string? crypt (string phrase, string setting);
}

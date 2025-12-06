#include <openssl/types.h>
#include <openssl/crypto.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <openssl/rsa.h>
#include <openssl/bio.h>
#include <openssl/pem.h>

// the dream
// https://github.com/kokke
// https://github.com/bitcoin-core/secp256k1/tree/master

struct Big_Int
{
    bignum_st* handle;
    bool is_free;
    bool is_const;
    uint8 base;
};

struct Big_Int_Cache
{
    bignum_ctx* bn_ctx;
    Array<Big_Int> elements;
    int last_taken;
};

struct ECDSA
{
    Big_Int order_n;
    Big_Int order_n_half;
    Big_Int order_n_minus_one;
    Big_Int gx;
    Big_Int gy;
    Big_Int p;
    Big_Int a;
};

struct Big_Int_Constants
{
    ECDSA ecdsa;
    Big_Int million;
    Big_Int billion;
    Big_Int zero;
    Big_Int one;
    Big_Int two;
    Big_Int three;
    Big_Int four;
    Big_Int eight;
};

struct Crypto_Operation
{
    void* ctx;
    void* alghoritm;
};

struct Crypto_Context
{
    ossl_lib_ctx_st* lib_ctx;

    Crypto_Operation keccak;
    Crypto_Operation sha256;
    Crypto_Operation sha512;
    Crypto_Operation blake256;
    Crypto_Operation blake512;
    Crypto_Operation hmac;
    Crypto_Operation pbkdf2;
    Crypto_Operation aes256cbc;
    Crypto_Operation aes256gcm;
    Crypto_Operation rng;
    Crypto_Operation rsa;
    Crypto_Operation secp256k1;
    Crypto_Operation ed25519;

    Big_Int_Cache big_int_cache;
    Big_Int_Constants big_int_const;
};

thread_local Crypto_Context __crypto;

proc void ssl_error()
{
    auto err_code = ERR_get_error();
    auto err_str = tstring(256);
    ERR_error_string_n(err_code, (char*)err_str.data, err_str.count);
    log_error("[CRYPTO ERROR]: %s", err_str.data);
}

enum class Fetch_Type
{
    MESSAGE_DIGEST = 0,
    MESSAGE_AUTH_CODE = 1,
    KEY_DERIVATION_FUNC = 2,
    CIPHER = 3,
    RNG = 4,
    KEYPAIR = 5,
    ELIPTIC_CURVE = 6,
};

inline proc int get_eliptic_curve_id_by_name(string name)
{
    if (name == "SECP256K1") return NID_secp256k1;

    Assert(false, "%s not supported.", name.data);
    return -1;
}

proc Crypto_Operation fetch(Crypto_Context& ctx, Fetch_Type type, string alghoritm_name)
{
    Crypto_Operation op = {};

    switch (type)
    {
    case Fetch_Type::MESSAGE_DIGEST:
    {
        op.ctx = EVP_MD_CTX_new();
        op.alghoritm = EVP_MD_fetch(ctx.lib_ctx, (char*)alghoritm_name.data, NULL);
    } break;
    case Fetch_Type::MESSAGE_AUTH_CODE:
    {
        op.alghoritm = EVP_MAC_fetch(ctx.lib_ctx, (char*)alghoritm_name.data, NULL);
        op.ctx = EVP_MAC_CTX_new((EVP_MAC*)op.alghoritm);
    } break;
    case Fetch_Type::KEY_DERIVATION_FUNC:
    {
        op.alghoritm = EVP_KDF_fetch(ctx.lib_ctx, (char*)alghoritm_name.data, NULL);
        op.ctx = EVP_KDF_CTX_new((EVP_KDF*)op.alghoritm);
    } break;
    case Fetch_Type::CIPHER:
    {
        op.alghoritm = EVP_CIPHER_fetch(ctx.lib_ctx, (char*)alghoritm_name.data, NULL);
        op.ctx = EVP_CIPHER_CTX_new();
    } break;
    case Fetch_Type::RNG:
    {
        op.alghoritm = EVP_RAND_fetch(ctx.lib_ctx, (char*)alghoritm_name.data, NULL);
        op.ctx = EVP_RAND_CTX_new((EVP_RAND*)op.alghoritm, NULL);
        ossl_param_st params[2];
        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_DRBG_PARAM_CIPHER, "AES-256-CTR", 0);
        params[1] = OSSL_PARAM_construct_end();
        const auto STRENGTH = 128;
        EVP_RAND_instantiate((EVP_RAND_CTX*)op.ctx, STRENGTH, 0, NULL, 0, params);
    } break;
    case Fetch_Type::KEYPAIR:
    {
        auto [evp_id, ok] = string_to_int32(alghoritm_name);
        op.ctx = EVP_PKEY_CTX_new_id(evp_id, NULL);
        op.alghoritm = EVP_MD_CTX_new();
    } break;
    case Fetch_Type::ELIPTIC_CURVE:
    {
        op.ctx = EC_GROUP_new_by_curve_name_ex(ctx.lib_ctx, NULL,
            get_eliptic_curve_id_by_name(alghoritm_name));
        op.alghoritm = EC_POINT_new((EC_GROUP*)op.ctx);
    } break;
    }

    return op;
}

proc string get_hex(string bytes);

proc void init_big_int_cache(Crypto_Context& ctx, int size)
{
    auto& cache = ctx.big_int_cache;

    cache.bn_ctx = BN_CTX_new_ex(ctx.lib_ctx);
    cache.elements = NewArray<Big_Int>(&heap_allocator, size);

    For(i, size)
    {
        auto bn = array_add(cache.elements, {});
        bn->handle = BN_new();
        bn->is_free = true;
        bn->is_const = false;
    }
}

proc Big_Int& find_first_free(Big_Int_Cache& cache)
{
    ArrayFor(cache.elements)
    {
        if (it.value_ptr->is_free)
        {
            it.value_ptr->is_free = false;
            return it.value();
        }
    }

    static Big_Int dummy = {};
    return dummy;
}

template<int base, bool is_const>
proc Big_Int new_big_int(Crypto_Context& ctx, string value)
{
    static_assert(base == 2 || base == 10 || base == 16);

    Big_Int n;

    if constexpr (is_const)
    {
        n.handle = BN_new();
        n.is_free = false;
        n.is_const = true;
    }
    else
    {
        n = find_first_free(ctx.big_int_cache);
    }

    if constexpr (base == 2) n.handle = BN_bin2bn(value.data, value.count, NULL);
    else if constexpr (base == 10) BN_dec2bn(&n.handle, (const char*)value.data);
    else if constexpr (base == 16) BN_hex2bn(&n.handle, (const char*)value.data);

    n.base = base;

    return n;
}

proc inline void free_big_int(Big_Int& n) { if (!n.is_const) n.is_free = true; }
proc inline void free(Big_Int& n) { free_big_int(n); }

#define defer_free_big_int(N) _Big_Int_Defer_Free SET_UNIQUE_NAME(_dFree) = { &N };

struct _Big_Int_Defer_Free
{
    Big_Int* N;
    ~_Big_Int_Defer_Free() { if (N) { free_big_int(*N); } }
};

template<int base>
proc Big_Int const_big_int(string value) { return new_big_int<base, true>(__crypto, value); }

template<int base>
proc Big_Int new_big_int(string value) { return new_big_int<base, false>(__crypto, value); }

proc string big_int_to_bytes(Big_Int a, int num_bytes)
{
    auto r = tstring(num_bytes);
    BN_bn2binpad(a.handle, r.data, r.count);
    return r;
}

static inline Big_Int operator>>(Big_Int a, int by)
{
    auto result = new_big_int<2>("0");
    if (by == 1)
        BN_rshift1(result.handle, a.handle);
    else
        BN_rshift(result.handle, a.handle, by);
    return result;
}

proc Big_Int_Constants init_big_int_constants()
{
    Big_Int_Constants c;

    c.ecdsa.order_n = const_big_int<10>("115792089237316195423570985008687907852837564279074904382605163141518161494337");
    c.ecdsa.order_n_half = c.ecdsa.order_n >> 1;
    c.ecdsa.order_n_minus_one = const_big_int<10>("115792089237316195423570985008687907852837564279074904382605163141518161494336");
    c.ecdsa.gx = const_big_int<10>("55066263022277343669578718895168534326250603453777594175500187360389116729240");
    c.ecdsa.gy = const_big_int<10>("32670510020758816978083085130507043184471273380659243275938904335757337482424");
    c.ecdsa.p = const_big_int<10>("115792089237316195423570985008687907853269984665640564039457584007908834671663");
    c.ecdsa.a = const_big_int<10>("0");

    c.million = const_big_int<10>("1000000");
    c.billion = const_big_int<10>("1000000000");
    c.zero = const_big_int<10>("0");
    c.one = const_big_int<10>("1");
    c.two = const_big_int<10>("2");
    c.three = const_big_int<10>("3");
    c.four = const_big_int<10>("4");
    c.eight = const_big_int<10>("8");

    return c;
}

proc void init_crypto_context()
{
    __crypto = {};

    __crypto.lib_ctx = OSSL_LIB_CTX_new();

    __crypto.keccak = fetch(__crypto, Fetch_Type::MESSAGE_DIGEST, "KECCAK-256");
    __crypto.sha256 = fetch(__crypto, Fetch_Type::MESSAGE_DIGEST, "SHA2-256");
    __crypto.sha512 = fetch(__crypto, Fetch_Type::MESSAGE_DIGEST, "SHA2-512");
    __crypto.blake256 = fetch(__crypto, Fetch_Type::MESSAGE_DIGEST, "BLAKE2s256");
    __crypto.blake512 = fetch(__crypto, Fetch_Type::MESSAGE_DIGEST, "BLAKE2b512");
    __crypto.hmac = fetch(__crypto, Fetch_Type::MESSAGE_AUTH_CODE, "HMAC");
    __crypto.pbkdf2 = fetch(__crypto, Fetch_Type::KEY_DERIVATION_FUNC, "PBKDF2");
    __crypto.aes256cbc = fetch(__crypto, Fetch_Type::CIPHER, "AES-256-CBC");
    __crypto.aes256gcm = fetch(__crypto, Fetch_Type::CIPHER, "AES-256-GCM");
    __crypto.rng = fetch(__crypto, Fetch_Type::RNG, "CTR-DRBG");
    __crypto.rsa = fetch(__crypto, Fetch_Type::KEYPAIR, STRINGIFY(EVP_PKEY_RSA));
    __crypto.secp256k1 = fetch(__crypto, Fetch_Type::ELIPTIC_CURVE, "SECP256K1");
    __crypto.ed25519 = fetch(__crypto, Fetch_Type::KEYPAIR, STRINGIFY(EVP_PKEY_ED25519));

    init_big_int_cache(__crypto, 128);
    __crypto.big_int_const = init_big_int_constants();
}

proc string get_random_bytes_default(Crypto_Context& ctx, int bytes_count)
{
    auto res = tstring(bytes_count);
    EVP_RAND_generate((EVP_RAND_CTX*)ctx.rng.ctx, res.data, bytes_count, 0, 0, NULL, 0);
    return res;
}

proc string get_random_bytes(int count) { return get_random_bytes_default(__crypto, count); }

static constexpr char* HEX_CHARS = "0123456789abcdef";

template<int bytes_count>
proc string hash(Crypto_Context& ctx, Crypto_Operation op, void* data, int size)
{
    auto res = tstring(bytes_count);

    EVP_MD_CTX_reset((EVP_MD_CTX*)op.ctx);
    EVP_DigestInit((EVP_MD_CTX*)op.ctx, (EVP_MD*)op.alghoritm);
    EVP_DigestUpdate((EVP_MD_CTX*)op.ctx, data, size);
    EVP_DigestFinal((EVP_MD_CTX*)op.ctx, res.data, NULL);

    return res;
}

proc string keccak256(void* data, int size) { return hash<32>(__crypto, __crypto.keccak, data, size); }
proc string keccak256(string data) { return hash<32>(__crypto, __crypto.keccak, data.data, data.count); }
proc string sha256(void* data, int size) { return hash<32>(__crypto, __crypto.sha256, data, size); }
proc string sha256(string data) { return hash<32>(__crypto, __crypto.sha256, data.data, data.count); }
proc string sha512(void* data, int size) { return hash<64>(__crypto, __crypto.sha512, data, size); }
proc string sha512(string data) { return hash<64>(__crypto, __crypto.sha512, data.data, data.count); }
proc string blake256(void* data, int size) { return hash<32>(__crypto, __crypto.blake256, data, size); }
proc string blake256(string data) { return hash<32>(__crypto, __crypto.blake256, data.data, data.count); }
proc string blake512(void* data, int size) { return hash<64>(__crypto, __crypto.blake512, data, size); }
proc string blake512(string data) { return hash<64>(__crypto, __crypto.blake512, data.data, data.count); }

template<int bytes_count>
proc string hmac(Crypto_Context& ctx, Crypto_Operation hash, void* key, int key_size, void* data, int data_size)
{
    ossl_param_st params[3];
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, (char*)EVP_MD_get0_name((EVP_MD*)hash.alghoritm), 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_KEY, key, key_size);
    params[2] = OSSL_PARAM_construct_end();

    EVP_MAC_CTX_set_params((EVP_MAC_CTX*)ctx.hmac.ctx, params);

    auto res = tstring(bytes_count);

    EVP_MAC_init((EVP_MAC_CTX*)ctx.hmac.ctx, (uint8*)key, key_size, params);
    EVP_MAC_update((EVP_MAC_CTX*)ctx.hmac.ctx, (uint8*)data, data_size);
    size_t out_size = 0;
    EVP_MAC_final((EVP_MAC_CTX*)ctx.hmac.ctx, res.data, &out_size, res.count);

    return res;
}

proc string hmac_sha256(void* key, int key_size, void* data, int data_size) { return hmac<32>(__crypto, __crypto.sha256, key, key_size, data, data_size); }
proc string hmac_sha256(string key, string data) { return hmac<32>(__crypto, __crypto.sha256, key.data, key.count, data.data, data.count); }
proc string hmac_sha512(void* key, int key_size, void* data, int data_size) { return hmac<64>(__crypto, __crypto.sha512, key, key_size, data, data_size); }
proc string hmac_sha512(string key, string data) { return hmac<64>(__crypto, __crypto.sha512, key.data, key.count, data.data, data.count); }

template<int bytes_count>
proc string pbkdf(Crypto_Context& ctx, Crypto_Operation hash, void* pass, int pass_size, void* salt, int salt_size, uint32 iterations)
{
    ossl_param_st params[5];
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char*)EVP_MD_get0_name((EVP_MD*)hash.alghoritm), 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, pass, pass_size);
    params[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, salt, salt_size);
    params[3] = OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ITER, &iterations);
    params[4] = OSSL_PARAM_construct_end();
    EVP_KDF_CTX_set_params((EVP_KDF_CTX*)ctx.pbkdf2.ctx, params);

    auto res = tstring(bytes_count);

    EVP_KDF_derive((EVP_KDF_CTX*)ctx.pbkdf2.ctx, res.data, res.count, params);

    return res;
}

proc string pbkdf_sha256(void* pass, int pass_size, void* salt, int salt_size, int32 iterations) { return pbkdf<32>(__crypto, __crypto.sha256, pass, pass_size, salt, salt_size, iterations); }
proc string pbkdf_sha256(string pass, string salt, uint32 iterations) { return pbkdf<32>(__crypto, __crypto.sha256, pass.data, pass.count, salt.data, salt.count, iterations); }
proc string pbkdf_sha512(void* pass, int pass_size, void* salt, int salt_size, uint32 iterations) { return pbkdf<64>(__crypto, __crypto.sha512, pass, pass_size, salt, salt_size, iterations); }
proc string pbkdf_sha512(string pass, string salt, uint32 iterations) { return pbkdf<64>(__crypto, __crypto.sha512, pass.data, pass.count, salt.data, salt.count, iterations); }

template <int key_size>
proc string cipher_encrypt_cbc(Crypto_Context& ctx, Crypto_Operation cipher, void* key, void* data, int data_size)
{
    auto block_size = EVP_CIPHER_get_block_size((EVP_CIPHER*)cipher.alghoritm);
    auto iv = get_random_bytes_default(ctx, block_size);

    auto bytes = tstring(data_size + block_size * 2);

    memcpy(bytes.data, iv.data, block_size);

    EVP_CIPHER_CTX_reset((EVP_CIPHER_CTX*)cipher.ctx);
    EVP_EncryptInit_ex((EVP_CIPHER_CTX*)cipher.ctx, (EVP_CIPHER*)cipher.alghoritm, NULL, (uint8*)key, iv.data);

    int out_len_1 = 0;
    int out_len_2 = 0;
    EVP_EncryptUpdate((EVP_CIPHER_CTX*)cipher.ctx, bytes.data + block_size, &out_len_1, (uint8*)data, data_size);
    EVP_EncryptFinal_ex((EVP_CIPHER_CTX*)cipher.ctx, bytes.data + block_size + out_len_1, &out_len_2);

    auto bytes_count = block_size + out_len_1 + out_len_2;
    auto res = tstring(bytes_count);

    memcpy(res.data, bytes.data, bytes_count);

    return res;
}

template <int key_size>
proc string cipher_decrypt_cbc(Crypto_Context& ctx, Crypto_Operation cipher, void* key, void* data, int data_size)
{
    auto block_size = EVP_CIPHER_get_block_size((EVP_CIPHER*)cipher.alghoritm);
    auto iv = talloc(block_size);
    memcpy(iv, data, block_size);

    auto bytes = tstring(data_size - block_size);

    EVP_CIPHER_CTX_reset((EVP_CIPHER_CTX*)cipher.ctx);
    EVP_DecryptInit_ex((EVP_CIPHER_CTX*)cipher.ctx, (EVP_CIPHER*)cipher.alghoritm, NULL, (uint8*)key, iv);

    int out_len_1 = 0;
    int out_len_2 = 0;
    EVP_DecryptUpdate((EVP_CIPHER_CTX*)cipher.ctx, bytes.data, &out_len_1, (uint8*)data + block_size, data_size - block_size);
    auto ok = EVP_DecryptFinal_ex((EVP_CIPHER_CTX*)cipher.ctx, bytes.data + out_len_1, &out_len_2);
    if (ok != 1) ssl_error();

    auto bytes_count = out_len_1 + out_len_2;
    auto res = tstring(bytes_count);

    memcpy(res.data, bytes.data, bytes_count);

    return res;
}

proc string aes256cbc_encrypt(void* key, void* data, int data_size) { return cipher_encrypt_cbc<32>(__crypto, __crypto.aes256cbc, key, data, data_size); }
proc string aes256cbc_encrypt(string key, string data) { return cipher_encrypt_cbc<32>(__crypto, __crypto.aes256cbc, key.data, data.data, data.count); }
proc string aes256cbc_decrypt(void* key, void* data, int data_size) { return cipher_decrypt_cbc<32>(__crypto, __crypto.aes256cbc, key, data, data_size); }
proc string aes256cbc_decrypt(string key, string data) { return cipher_decrypt_cbc<32>(__crypto, __crypto.aes256cbc, key.data, data.data, data.count); }

template <int key_size>
proc string cipher_encrypt_gcm(Crypto_Context& ctx, Crypto_Operation cipher, void* key, void* data, int data_size)
{
    constexpr int TAG_LEN = 16;
    constexpr int IV_LEN = 12;

    auto iv = get_random_bytes_default(ctx, IV_LEN);
    auto out_buf = tstring(IV_LEN + data_size + TAG_LEN);

    memcpy(out_buf.data, iv.data, IV_LEN);

    EVP_CIPHER_CTX_reset((EVP_CIPHER_CTX*)cipher.ctx);
    EVP_EncryptInit_ex((EVP_CIPHER_CTX*)cipher.ctx, (EVP_CIPHER*)cipher.alghoritm, NULL, NULL, NULL);
    EVP_CIPHER_CTX_ctrl((EVP_CIPHER_CTX*)cipher.ctx, EVP_CTRL_GCM_SET_IVLEN, IV_LEN, NULL);
    EVP_EncryptInit_ex((EVP_CIPHER_CTX*)cipher.ctx, NULL, NULL, (uint8*)key, iv.data);

    int len = 0, total_len = 0;
    EVP_EncryptUpdate((EVP_CIPHER_CTX*)cipher.ctx, out_buf.data + IV_LEN, &len, (uint8*)data, data_size);
    total_len = len;

    len = 0;
    EVP_EncryptFinal_ex((EVP_CIPHER_CTX*)cipher.ctx, out_buf.data + IV_LEN + len, &len);
    total_len += len;

    uint8 tag[TAG_LEN];
    EVP_CIPHER_CTX_ctrl((EVP_CIPHER_CTX*)cipher.ctx, EVP_CTRL_GCM_GET_TAG, TAG_LEN, tag);
    memcpy(out_buf.data + IV_LEN + total_len, tag, TAG_LEN);

    out_buf.count = IV_LEN + total_len + TAG_LEN;
    return out_buf;
}

template <int key_size>
proc string cipher_decrypt_gcm(Crypto_Context& ctx, Crypto_Operation cipher, void* key, void* data, int data_size)
{
    constexpr int TAG_LEN = 16;
    constexpr int IV_LEN = 12;

    if (data_size < IV_LEN + TAG_LEN)
        return EMPTY_STRING;

    auto iv = (uint8*)data;
    auto tag = (uint8*)data + data_size - TAG_LEN;
    auto ciphertext = (uint8*)data + IV_LEN;
    int ciphertext_len = data_size - IV_LEN - TAG_LEN;

    auto out_buf = tstring(ciphertext_len);

    EVP_CIPHER_CTX_reset((EVP_CIPHER_CTX*)cipher.ctx);
    EVP_DecryptInit_ex((EVP_CIPHER_CTX*)cipher.ctx, (EVP_CIPHER*)cipher.alghoritm, NULL, NULL, NULL);
    EVP_CIPHER_CTX_ctrl((EVP_CIPHER_CTX*)cipher.ctx, EVP_CTRL_GCM_SET_IVLEN, IV_LEN, NULL);
    EVP_DecryptInit_ex((EVP_CIPHER_CTX*)cipher.ctx, NULL, NULL, (uint8*)key, iv);

    int len = 0, total_len = 0;
    EVP_DecryptUpdate((EVP_CIPHER_CTX*)cipher.ctx, out_buf.data, &len, ciphertext, ciphertext_len);
    total_len = len;

    EVP_CIPHER_CTX_ctrl((EVP_CIPHER_CTX*)cipher.ctx, EVP_CTRL_GCM_SET_TAG, TAG_LEN, (void*)tag);
    int ok = EVP_DecryptFinal_ex((EVP_CIPHER_CTX*)cipher.ctx, out_buf.data + len, &len);
    if (ok <= 0) return EMPTY_STRING;  // auth failed

    out_buf.count = total_len + len;
    return out_buf;
}

proc string aes256gcm_encrypt(void* key, void* data, int data_size) { return cipher_encrypt_gcm<32>(__crypto, __crypto.aes256gcm, key, data, data_size); }
proc string aes256gcm_encrypt(string key, string data) { return cipher_encrypt_gcm<32>(__crypto, __crypto.aes256gcm, key.data, data.data, data.count); }
proc string aes256gcm_decrypt(void* key, void* data, int data_size) { return cipher_decrypt_gcm<32>(__crypto, __crypto.aes256gcm, key, data, data_size); }
proc string aes256gcm_decrypt(string key, string data) { return cipher_decrypt_gcm<32>(__crypto, __crypto.aes256gcm, key.data, data.data, data.count); }

proc string aes256gcm_decrypt2(string key, string iv, string cipher, string tag)
{
    string output = tstring(cipher.count);
    int out_len = 0;

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return EMPTY_STRING; // handle error properly in production

    int ok = 1;

    ok &= EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL);
    ok &= EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, iv.count, NULL);
    ok &= EVP_DecryptInit_ex(ctx, NULL, NULL, (const uint8*)key.data, (const uint8*)iv.data);

    int len = 0;
    ok &= EVP_DecryptUpdate(ctx, (uint8*)output.data, &len, (const uint8*)cipher.data, cipher.count);
    out_len = len;

    ok &= EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, tag.count, (void*)tag.data);
    int final_ok = EVP_DecryptFinal_ex(ctx, (uint8*)output.data + len, &len);
    out_len += len;

    EVP_CIPHER_CTX_free(ctx);

    if (!ok || !final_ok)
    {
        log_error("[CRYPTO ERROR]: OpenSSL AES-GCM decryption failed");
        return EMPTY_STRING;
    }

    output.count = out_len;
    return output;
}

inline int __index_of(char c)
{
    for (int i = 0; i < 16; ++i)
    {
        if (HEX_CHARS[i] == c)
        {
            return i;
        }
    }
    return -1;
}

proc string get_hex(string bytes)
{
    auto res = tstring(bytes.count * 2);
    For(i, bytes.count)
    {
        res[2 * i] = HEX_CHARS[(bytes[i] >> 4) & 0xF];
        res[2 * i + 1] = HEX_CHARS[bytes[i] & 0xF];
    }
    return res;
}

proc string get_bytes(string hex)
{
    if (hex.count % 2 != 0)
    {
        log_error("Invalid hex string length.");
        return EMPTY_STRING;
    }

    auto res = tstring(hex.count / 2);
    For(i, hex.count / 2)
    {
        auto high_nibble = __index_of(hex[2 * i]) << 4;
        auto low_nibble = __index_of(hex[2 * i + 1]);
        if (high_nibble == -1 || low_nibble == -1)
        {
            log_error("Invalid character in hex string.");
            return EMPTY_STRING;
        }
        res[i] = high_nibble | low_nibble;
    }
    return res;
}

static inline bool operator==(Big_Int lhs, Big_Int rhs) { return BN_cmp(lhs.handle, rhs.handle) == 0; }
static inline bool operator!=(Big_Int lhs, Big_Int rhs) { return !(lhs == rhs); }
static inline bool operator>(Big_Int lhs, Big_Int rhs) { return BN_cmp(lhs.handle, rhs.handle) > 0; }
static inline bool operator>=(Big_Int lhs, Big_Int rhs) { return BN_cmp(lhs.handle, rhs.handle) >= 0; }
static inline bool operator<(Big_Int lhs, Big_Int rhs) { return BN_cmp(lhs.handle, rhs.handle) < 0; }
static inline bool operator<=(Big_Int lhs, Big_Int rhs) { return BN_cmp(lhs.handle, rhs.handle) <= 0; }

static inline Big_Int operator+(Big_Int lhs, Big_Int rhs)
{
    auto result = new_big_int<2>("0");
    BN_add(result.handle, lhs.handle, rhs.handle);
    return result;
}

static inline Big_Int operator-(Big_Int lhs, Big_Int rhs)
{
    auto result = new_big_int<2>("0");
    BN_sub(result.handle, lhs.handle, rhs.handle);
    return result;
}

static inline Big_Int operator*(Big_Int lhs, Big_Int rhs)
{
    auto result = new_big_int<2>("0");
    BN_mul(result.handle, lhs.handle, rhs.handle, __crypto.big_int_cache.bn_ctx);
    return result;
}

static inline Big_Int operator/(Big_Int lhs, Big_Int rhs)
{
    auto result = new_big_int<2>("0");
    BN_div(result.handle, NULL, lhs.handle, rhs.handle, __crypto.big_int_cache.bn_ctx);
    return result;
}

static Big_Int inline operator%(Big_Int lhs, Big_Int rhs)
{
    auto result = new_big_int<2>("0");
    BN_div(NULL, result.handle, lhs.handle, rhs.handle, __crypto.big_int_cache.bn_ctx);
    return result;
}

inline Big_Int pow(Big_Int a, uint32 p)
{
    Big_Int result;
    auto exponent = new_big_int<2>(tstringf("%u", p));
    BN_exp(result.handle, a.handle, exponent.handle, __crypto.big_int_cache.bn_ctx);
    free(exponent);
    return result;
}

inline bool is_zero(Big_Int a) { return (bool)BN_is_zero(a.handle); }
inline bool is_one(Big_Int a) { return (bool)BN_is_one(a.handle); }
inline bool is_odd(Big_Int a) { return (bool)BN_is_odd(a.handle); }

inline Big_Int mod_inverse(Big_Int a, Big_Int n)
{
    auto result = new_big_int<2>("0");
    BN_mod_inverse(result.handle, a.handle, n.handle, __crypto.big_int_cache.bn_ctx);
    return result;
}

inline void eliptic_curve_reset_point(Crypto_Operation curve)
{
    EC_POINT_set_to_infinity((EC_GROUP*)curve.ctx, (EC_POINT*)curve.alghoritm);
}

inline void eliptic_curve_mul_point_by(Crypto_Context ctx, Crypto_Operation curve, Big_Int by)
{
    EC_POINT_mul((EC_GROUP*)curve.ctx, (EC_POINT*)curve.alghoritm, by.handle, NULL, NULL, ctx.big_int_cache.bn_ctx);
}

proc string eliptic_curve_point_to_bytes(Crypto_Context ctx, Crypto_Operation curve, bool is_compressed)
{
    auto form = is_compressed ? POINT_CONVERSION_COMPRESSED : POINT_CONVERSION_UNCOMPRESSED;
    auto bytes_count = is_compressed ? 33 : 65;

    auto bytes = tstring(bytes_count);

    EC_POINT_point2oct((EC_GROUP*)curve.ctx, (EC_POINT*)curve.alghoritm, form, bytes.data, bytes.count, ctx.big_int_cache.bn_ctx);

    return bytes;
}

struct Eliptic_Curve_Coords
{
    Big_Int x;
    Big_Int y;
};

proc Eliptic_Curve_Coords eliptic_curve_get_coordinates(Crypto_Context ctx, Crypto_Operation curve)
{
    Eliptic_Curve_Coords coords;
    coords.x = new_big_int<2>("0");
    coords.y = new_big_int<2>("0");

    EC_POINT_get_affine_coordinates((EC_GROUP*)curve.ctx, (EC_POINT*)curve.alghoritm,
        coords.x.handle, coords.y.handle, ctx.big_int_cache.bn_ctx);

    return coords;
}

proc void secp256k1_reset_point() { eliptic_curve_reset_point(__crypto.secp256k1); }
proc void secp256k1_mul_point_by(Big_Int by) { eliptic_curve_mul_point_by(__crypto, __crypto.secp256k1, by); }
proc string secp256k1_point_to_bytes(bool is_compressed) { return eliptic_curve_point_to_bytes(__crypto, __crypto.secp256k1, is_compressed); }
proc Eliptic_Curve_Coords secp256k1_get_coordinates() { return eliptic_curve_get_coordinates(__crypto, __crypto.secp256k1); }

static constexpr int RSA_KEY_SIZE_512 = 512;
static constexpr int RSA_KEY_SIZE_1024 = 1024;
static constexpr int RSA_KEY_SIZE_2048 = 2048;
static constexpr int RSA_KEY_SIZE_4096 = 4096;

enum class Keypair_Strength
{
    AUTO = 0,
    LOW = RSA_KEY_SIZE_512,
    MEDIUM = RSA_KEY_SIZE_1024,
    HIGH = RSA_KEY_SIZE_2048,
    VERY_HIGH = RSA_KEY_SIZE_4096,
};

enum class Keypair_Type
{
    RSA,
    ED25519,
};

struct Crypto_Keypair
{
    Keypair_Type type;
    evp_pkey_st* handle;
    evp_pkey_ctx_st* ctx;
    bio_st* public_key;
    bio_st* private_key;
    evp_md_ctx_st* md_ctx;
};

proc Crypto_Keypair generate_crypto_keypair(Crypto_Context ctx, Keypair_Type type, Keypair_Strength strength)
{
    Crypto_Keypair keypair;
    int success = 0;

    EVP_PKEY_CTX* keypair_ctx = NULL;
    EVP_MD_CTX* md_ctx = NULL;

    switch (type)
    {
    case Keypair_Type::RSA: keypair_ctx = (EVP_PKEY_CTX*)ctx.rsa.ctx; md_ctx = (EVP_MD_CTX*)ctx.rsa.alghoritm; break;
    case Keypair_Type::ED25519: keypair_ctx = (EVP_PKEY_CTX*)ctx.ed25519.ctx; md_ctx = (EVP_MD_CTX*)ctx.ed25519.alghoritm; break;
    }
    Assert(keypair_ctx);

    success = EVP_PKEY_keygen_init(keypair_ctx);
    if (strength != Keypair_Strength::AUTO)
        success = EVP_PKEY_CTX_set_rsa_keygen_bits(keypair_ctx, (int)strength);
    success = EVP_PKEY_keygen(keypair_ctx, &keypair.handle);

    keypair.public_key = BIO_new(BIO_s_mem());
    success = PEM_write_bio_PUBKEY(keypair.public_key, keypair.handle);

    keypair.private_key = BIO_new(BIO_s_mem());
    success = PEM_write_bio_PrivateKey(keypair.private_key, keypair.handle, NULL, NULL, 0, NULL, NULL);

    keypair.ctx = EVP_PKEY_CTX_new(keypair.handle, NULL);

    keypair.md_ctx = md_ctx;

    return keypair;
}

proc string keypair_encrypt(Crypto_Context ctx, Crypto_Keypair keypair, void* data, int size)
{
    size_t bytes_count;

    EVP_PKEY_encrypt_init(keypair.ctx);

    auto success = EVP_PKEY_encrypt((EVP_PKEY_CTX*)keypair.ctx, NULL, &bytes_count, (uint8*)data, size);
    if (success <= 0) ssl_error();

    auto res = tstring(bytes_count);

    success = EVP_PKEY_encrypt((EVP_PKEY_CTX*)keypair.ctx, res.data, &bytes_count, (uint8*)data, size);
    if (success <= 0) ssl_error();

    return res;
}

proc string keypair_decrypt(Crypto_Context ctx, Crypto_Keypair keypair, void* data, int size)
{
    size_t bytes_count;

    EVP_PKEY_decrypt_init(keypair.ctx);

    auto success = EVP_PKEY_decrypt((EVP_PKEY_CTX*)keypair.ctx, NULL, &bytes_count, (uint8*)data, size);
    if (!success) ssl_error();

    auto bytes = talloc(bytes_count);

    success = EVP_PKEY_decrypt((EVP_PKEY_CTX*)keypair.ctx, bytes, &bytes_count, (uint8*)data, size);
    if (!success) ssl_error();

    auto res = tstring(bytes_count);
    memcpy(res.data, bytes, bytes_count);

    return res;
}

proc void destroy_keypair(Crypto_Keypair& keypair)
{
    if (keypair.private_key)
    {
        uint8* data;
        auto len = BIO_get_mem_data(keypair.private_key, &data);
        OPENSSL_cleanse(data, len);
        BIO_free(keypair.private_key);
        keypair.private_key = NULL;
    }
    if (keypair.public_key)
    {
        uint8* data;
        auto len = BIO_get_mem_data(keypair.public_key, &data);
        OPENSSL_cleanse(data, len);
        BIO_free(keypair.public_key);
        keypair.public_key = NULL;
    }

    if (keypair.handle)
    {
        EVP_PKEY_free(keypair.handle);
        keypair.handle = NULL;
    }
    if (keypair.ctx)
    {
        EVP_PKEY_CTX_free(keypair.ctx);
        keypair.ctx = NULL;
    }
}

proc bool save_keypair(Crypto_Keypair keypair, string name)
{
    bool saved = false;

    if (keypair.private_key)
    {
        saved = true;
        uint8* data;
        auto len = BIO_get_mem_data(keypair.private_key, &data);
        write_entire_file(tstringf("%s_private.pem", name), data, len);
    }
    if (keypair.public_key)
    {
        saved = true;
        uint8* data;
        auto len = BIO_get_mem_data(keypair.public_key, &data);
        write_entire_file(tstringf("%s_public.pem", name), data, len);
    }

    return saved;
}

proc std::tuple<Crypto_Keypair, bool> load_keypair_private_key(string file_name)
{
    Crypto_Keypair keypair;

    auto bio = BIO_new_file((const char*)file_name.data, "r");
    if (!bio)
    {
        log_error("file %s not found.", file_name.data);
        return std::make_tuple(keypair, false);
    }

    keypair.handle = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    if (!keypair.handle)
    {
        log_error("failed to load private key for %. Maybe invalid?", file_name);
        return std::make_tuple(keypair, false);
    }

    BIO_free(bio);

    keypair.private_key = BIO_new(BIO_s_mem());
    PEM_write_bio_PrivateKey(keypair.private_key, keypair.handle, NULL, NULL, 0, NULL, NULL);

    keypair.public_key = BIO_new(BIO_s_mem());
    PEM_write_bio_PUBKEY(keypair.public_key, keypair.handle);

    keypair.ctx = EVP_PKEY_CTX_new(keypair.handle, NULL);

    return std::make_tuple(keypair, true);
}

proc std::tuple<Crypto_Keypair, bool> load_keypair_public_key(string file_name)
{
    Crypto_Keypair keypair;

    auto bio = BIO_new_file((const char*)file_name.data, "r");
    if (!bio)
    {
        log_error("file %s not found.", file_name.data);
        return std::make_tuple(keypair, false);
    }

    keypair.handle = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    if (!keypair.handle)
    {
        log_error("failed to load public key for %s. Maybe invalid?", file_name.data);
        return std::make_tuple(keypair, false);
    }

    BIO_free(bio);

    keypair.public_key = BIO_new(BIO_s_mem());
    PEM_write_bio_PUBKEY(keypair.public_key, keypair.handle);

    //NOTE: Probably already loaded by private keypair.
    if (!keypair.ctx) keypair.ctx = EVP_PKEY_CTX_new(keypair.handle, NULL);

    return std::make_tuple(keypair, true);
}

proc string rsa_encrypt(Crypto_Keypair keypair, void* data, int size) { return keypair_encrypt(__crypto, keypair, data, size); }
proc string rsa_encrypt(Crypto_Keypair keypair, string data) { return keypair_encrypt(__crypto, keypair, data.data, data.count); }
proc string rsa_decrypt(Crypto_Keypair keypair, void* data, int size) { return keypair_decrypt(__crypto, keypair, data, size); }
proc string rsa_decrypt(Crypto_Keypair keypair, string data) { return keypair_decrypt(__crypto, keypair, data.data, data.count); }

proc Crypto_Keypair generate_rsa_keypair(Keypair_Strength strength) { return generate_crypto_keypair(__crypto, Keypair_Type::RSA, strength); }

proc Crypto_Keypair generate_ed25519_keypair() { return generate_crypto_keypair(__crypto, Keypair_Type::ED25519, Keypair_Strength::AUTO); }

proc string sign_message(Crypto_Keypair keypair, string msg)
{
    auto ctx = keypair.md_ctx;
    auto success = EVP_MD_CTX_reset(ctx);

    success = EVP_DigestSignInit(ctx, NULL, NULL, NULL, keypair.handle);

    size_t sig_len = 0;
    success = EVP_DigestSign(ctx, NULL, &sig_len, msg.data, msg.count);

    auto sig_data = talloc(sig_len);
    success = EVP_DigestSign(ctx, sig_data, &sig_len, msg.data, msg.count);

    string result;
    result.data = sig_data;
    result.count = sig_len;

    return result;
}

proc bool verify_signed_message(Crypto_Keypair keypair, string msg, string signature)
{
    auto ctx = keypair.md_ctx;

    EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, keypair.handle);

    auto rc = EVP_DigestVerify(ctx, signature.data, signature.count, msg.data, msg.count);
    return rc;
}

proc void extract_ed25519_raw_bytes(Crypto_Keypair keypair, string& out_private_seed, string& out_public_key)
{
    size_t pub_len = 0;
    if (EVP_PKEY_get_raw_public_key(keypair.handle, NULL, &pub_len) <= 0)
    {
        ssl_error();
        return;
    }

    out_public_key = tstring(pub_len);
    EVP_PKEY_get_raw_public_key(keypair.handle, out_public_key.data, &pub_len);
    out_public_key.count = pub_len;

    size_t priv_len = 0;
    EVP_PKEY_get_raw_private_key(keypair.handle, NULL, &priv_len);

    out_private_seed = tstring(priv_len);
    EVP_PKEY_get_raw_private_key(keypair.handle, out_private_seed.data, &priv_len);
    out_private_seed.count = priv_len;
}

proc Crypto_Keypair create_ed25519_keypair_from_seed(string raw_seed)
{
    Assert(raw_seed.count == 32, "Ed25519 seed must be 32 bytes");

    Crypto_Keypair keypair = {};
    keypair.type = Keypair_Type::ED25519;

    EVP_PKEY* pkey = EVP_PKEY_new_raw_private_key(
        EVP_PKEY_ED25519,
        NULL,
        (const unsigned char*)raw_seed.data,
        raw_seed.count
    );
    if (!pkey)
    {
        ssl_error();
        return keypair;
    }

    keypair.handle = pkey;

    auto priv_mem = BIO_new(BIO_s_mem());
    PEM_write_bio_PrivateKey(priv_mem, pkey, NULL, NULL, 0, NULL, NULL);
    keypair.private_key = priv_mem;

    auto pub_mem = BIO_new(BIO_s_mem());
    PEM_write_bio_PUBKEY(pub_mem, pkey);
    keypair.public_key = pub_mem;

    keypair.ctx = EVP_PKEY_CTX_new(pkey, NULL);
    keypair.md_ctx = (EVP_MD_CTX*)__crypto.ed25519.alghoritm;

    return keypair;
}

static constexpr char BASE58_ALPHABET[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

proc string base58_encode_to_hex(string data)
{
    int carry;
    int i, j, high, zcount = 0;
    int size;

    while (zcount < data.count && !data[zcount])
        ++zcount;

    size = (data.count - zcount) * 138 / 100 + 1;
    auto buf = talloc(size);
    memset(buf, 0, size);

    for (i = zcount, high = size - 1; i < data.count; ++i, high = j)
    {
        for (carry = data[i], j = size - 1; (j > high) || carry; --j)
        {
            carry += 256 * buf[j];
            buf[j] = carry % 58;
            carry /= 58;
            if (!j)
            {
                // Otherwise j wraps to maxint which is > high
                break;
            }
        }
    }

    for (j = 0; j < size && !buf[j]; ++j);

    auto result = tstring(zcount + size - j);
    // auto result = tstring(zcount + size - j + 1); dal treba + 1?

    if (zcount)
        memset(result.data, '1', zcount);
    for (i = zcount; j < size; ++i, ++j)
        result[i] = BASE58_ALPHABET[buf[j]];

    return result;
}

static inline int8 base58_char_to_value(char c)
{
    for (int i = 0; i < 58; ++i)
    {
        if (BASE58_ALPHABET[i] == c)
            return i;
    }
    return -1; // invalid character
}

proc string base58_to_bytes(string input)
{
    // Approximate max decoded size: log(58)/log(256) ~= 0.733
    int size = input.count * 733 / 1000 + 1;
    auto bin = talloc(size);
    memset(bin, 0, size);

    for (int i = 0; i < input.count; ++i)
    {
        int8 val = base58_char_to_value(input[i]);
        if (val < 0) return EMPTY_STRING;

        int carry = val;
        for (int j = size - 1; j >= 0; --j)
        {
            carry += 58 * bin[j];
            bin[j] = carry % 256;
            carry /= 256;
        }
    }

    int leading_zeros = 0;
    while (leading_zeros < input.count && input[leading_zeros] == '1') ++leading_zeros;

    int start = 0;
    while (start < size && bin[start] == 0) ++start;

    auto result = tstring(leading_zeros + (size - start));
    memset(result.data, 0, leading_zeros); // Leading '1's = 0 bytes
    memcpy(result.data + leading_zeros, bin + start, size - start);
    return result;
}

static const char BASE64_ENCODE_TABLE[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

proc string base64_encode(string input)
{
    int len = input.count;
    int full_blocks = len / 3;
    int remainder = len % 3;
    int out_len = 4 * ((len + 2) / 3); // ceil to 4-char blocks

    string output = tstring(out_len);
    int i = 0, j = 0;

    while (i < full_blocks * 3)
    {
        uint8 b0 = input[i++];
        uint8 b1 = input[i++];
        uint8 b2 = input[i++];

        output[j++] = BASE64_ENCODE_TABLE[(b0 >> 2) & 0x3F];
        output[j++] = BASE64_ENCODE_TABLE[((b0 & 0x03) << 4) | ((b1 >> 4) & 0x0F)];
        output[j++] = BASE64_ENCODE_TABLE[((b1 & 0x0F) << 2) | ((b2 >> 6) & 0x03)];
        output[j++] = BASE64_ENCODE_TABLE[b2 & 0x3F];
    }

    if (remainder == 1)
    {
        uint8 b0 = input[i++];
        output[j++] = BASE64_ENCODE_TABLE[(b0 >> 2) & 0x3F];
        output[j++] = BASE64_ENCODE_TABLE[(b0 & 0x03) << 4];
        output[j++] = '=';
        output[j++] = '=';
    }
    else if (remainder == 2)
    {
        uint8 b0 = input[i++];
        uint8 b1 = input[i++];
        output[j++] = BASE64_ENCODE_TABLE[(b0 >> 2) & 0x3F];
        output[j++] = BASE64_ENCODE_TABLE[((b0 & 0x03) << 4) | ((b1 >> 4) & 0x0F)];
        output[j++] = BASE64_ENCODE_TABLE[(b1 & 0x0F) << 2];
        output[j++] = '=';
    }

    return output;
}

static const uint8 BASE64_DECODE_TABLE[256] = {
    0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
    0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
    0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 62  , 0x80, 0x80, 0x80, 63  ,
    52  , 53  , 54  , 55  , 56  , 57  , 58  , 59  , 60  , 61  , 0x80, 0x80, 0x80, 0  , 0x80, 0x80,
    0x80, 0  , 1   , 2   , 3   , 4   , 5   , 6   , 7   , 8   , 9   , 10  , 11  , 12  , 13  , 14  ,
    15  , 16  , 17  , 18  , 19  , 20  , 21  , 22  , 23  , 24  , 25  , 0x80, 0x80, 0x80, 0x80, 0x80,
    0x80, 26  , 27  , 28  , 29  , 30  , 31  , 32  , 33  , 34  , 35  , 36  , 37  , 38  , 39  , 40  ,
    41  , 42  , 43  , 44  , 45  , 46  , 47  , 48  , 49  , 50  , 51  , 0x80, 0x80, 0x80, 0x80, 0x80,
};

proc void init_base64_decode_table(uint8* table)
{
    for (int i = 0; i < 256; i++) table[i] = 0x80;
    for (int i = 0; i < 64; i++) table[(uint8)BASE64_ENCODE_TABLE[i]] = i;
    table['='] = 0;
}

proc string base64_decode(string encoded)
{
    if (encoded.count % 4 != 0) return EMPTY_STRING;

    uint8 table[256];
    init_base64_decode_table(table);

    int len = encoded.count;
    int padding = 0;
    if (encoded[len - 1] == '=') padding++;
    if (encoded[len - 2] == '=') padding++;

    int out_len = (len / 4) * 3 - padding;
    string output = tstring(out_len);
    int j = 0;

    for (int i = 0; i < len; i += 4)
    {
        uint8 sextet0 = table[(uint8)encoded[i]];
        uint8 sextet1 = table[(uint8)encoded[i + 1]];
        uint8 sextet2 = table[(uint8)encoded[i + 2]];
        uint8 sextet3 = table[(uint8)encoded[i + 3]];

        if (sextet0 == 0x80 || sextet1 == 0x80 || sextet2 == 0x80 || sextet3 == 0x80)
            return EMPTY_STRING;

        uint32 triple = (sextet0 << 18) | (sextet1 << 12) | (sextet2 << 6) | sextet3;

        if (j < out_len) output[j++] = (triple >> 16) & 0xFF;
        if (j < out_len) output[j++] = (triple >> 8) & 0xFF;
        if (j < out_len) output[j++] = triple & 0xFF;
    }

    return output;
}

string base64_decode2(string input)
{
    BIO* bio = BIO_new_mem_buf(input.data, input.count);
    BIO* b64 = BIO_new(BIO_f_base64());
    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL); // do not expect newlines

    bio = BIO_push(b64, bio);

    // Pre-allocate maximum size for decoded output
    int estimated_len = input.count * 3 / 4;
    string decoded = {};
    decoded.count = estimated_len;
    decoded.data = temp_allocator.Alloc(estimated_len);

    int decoded_len = BIO_read(bio, decoded.data, estimated_len);
    BIO_free_all(bio);

    decoded.count = decoded_len; // Fix the actual used size
    return decoded;
}

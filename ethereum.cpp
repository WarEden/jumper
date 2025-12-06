#include "mnemonic_words.hpp"

static constexpr int PUBLIC_ADDRESS_SIZE = 20;

enum class Mnemonic_Entropy_Size
{
    WORDS_12 = 128,
    WORDS_15 = 160,
    WORDS_18 = 192,
    WORDS_21 = 224,
    WORDS_24 = 256,
};

enum class Chain_Id : u64
{
    MAINNET = 1,
    SEPOLIA = 11155111,
    SKALE_MAINNET = 1482601649,
    SKALE_TESTNET = 37084624,
};

typedef string Bip_39_Mnemonic;

struct Bip_32_Root_Key
{
    string master_private_key;
    string chain_code;
};

struct Bip_44_Child_Key
{
    string private_key;
    string public_key;
    string chain_code;
};

struct Wallet
{
    struct Account
    {
        string private_key;
        string address;
        string address_hex;
    };

    Chain_Id chain_id;
    Account account;
};


/*
CS = ENT / 32
MS = (ENT + CS) / 11

|  ENT  | CS | ENT+CS |  MS  |
+-------+----+--------+------+
|  128  |  4 |   132  |  12  |
|  160  |  5 |   165  |  15  |
|  192  |  6 |   198  |  18  |
|  224  |  7 |   231  |  21  |
|  256  |  8 |   264  |  24  |
*/

static constexpr u32 BITS_DIV = 32;
static constexpr u32 WORDS_BIT_COUNT = 11;

static constexpr char* BINARY_TABLE[] = {
    "0000", "0001", "0010", "0011",
    "0100", "0101", "0110", "0111",
    "1000", "1001", "1010", "1011",
    "1100", "1101", "1110", "1111"
};

proc string hex_to_binary(string hex, int limit = 0)
{
    auto hex_size = limit == 0 ? hex.count : (limit / 8 + 1);

    auto r = tstring(hex_size * 4);

    int b = 0;
    For(i, hex_size)
    {
        auto h = hex[i];
        if (h >= '0' && h <= '9')
            memcpy(r.data + b, BINARY_TABLE[h - '0'], 4);
        else if (h >= 'a' && h <= 'f')
            memcpy(r.data + b, BINARY_TABLE[10 + h - 'a'], 4);
        else if (h >= 'A' && h <= 'F')
            memcpy(r.data + b, BINARY_TABLE[10 + h - 'A'], 4);
        else
            assert(false);

        b += 4;
    }

    assert(b == r.count);
    return r;
}

inline proc uint64 binary_to_u64(string b)
{
    uint64 r = 0;

    For(i, b.count)
        r = (r << 1) | (b[i] - '0');

    return r;
}

proc string sentance_from_entropy(string entropy, const int cs, const int ms)
{
    auto entropy_hash = sha256(entropy);

    auto segment = hex_to_binary(get_hex(entropy));
    auto checksum = hex_to_binary(get_hex(entropy_hash), cs);

    segment = tjoin({ segment, checksum });

    auto L = LARGEST_WORD_LENGTH;

    auto max_size = L * ms + WORDS_BIT_COUNT;

    auto sentance = tstring(max_size);
    int count = 0;

    For(i, ms)
    {
        string words_bits;
        words_bits.data = segment.data + WORDS_BIT_COUNT * i;
        words_bits.count = WORDS_BIT_COUNT;

        auto word_index = binary_to_u64(words_bits);
        auto word = MNEMONIC_WORDS[word_index];

        For(j, word.count)
            sentance[count++] = word[j];

        sentance[count++] = ' ';
    }

    sentance.count = count - 1;
    return sentance;
}

template<Mnemonic_Entropy_Size word_count = Mnemonic_Entropy_Size::WORDS_24>
proc Bip_39_Mnemonic create_random_mnemonic()
{
    const auto ENT = static_cast<int>(word_count);
    const auto CS = ENT / BITS_DIV;
    const auto MS = (ENT + CS) / WORDS_BIT_COUNT;

    auto entropy = get_random_bytes(ENT / 8);
    return sentance_from_entropy(entropy, CS, MS);
}

proc Bip_39_Mnemonic mnemonic_from_entropy_hex(string entropy_hex)
{
    const auto ENT = (entropy_hex.count / 2) * 8;
    const auto CS = ENT / BITS_DIV;
    const auto MS = (ENT + CS) / WORDS_BIT_COUNT;

    return sentance_from_entropy(get_bytes(entropy_hex), CS, MS);
}

typedef string Bip_39_Seed;

static const string ETH_SEED = "Bitcoin seed";
static const string SOL_SEED = "ed25519 seed";

proc Bip_39_Seed create_seed(string sentance, string passphrase = EMPTY_STRING)
{
    auto salt = tstringf("mnemonic%s", passphrase.data);
    auto result = pbkdf_sha512(sentance, salt, 2048);
    return result;
}

proc Bip_32_Root_Key create_root_key(Bip_39_Seed seed, string key)
{
    auto hash = hmac_sha512(key, seed);

    Bip_32_Root_Key root_key;
    root_key.master_private_key = slice(hash, 0, 32);
    root_key.chain_code = slice(hash, 32, 32);

    return root_key;
}

/*
According to BIP44, the key path is:
    m / 44' / 60' / account' / change / address_index.
        The 44' is the BIP44 purpose code
        the 60' is the coin type for Ethereum
        account' is the account index, change is usually 0 for main address
        address_index is the index of the address for the account.

    first account would be m / 44' / 60' / 0' / 0 / 0.
    In this path, the apostrophe (') signifies a hardened derivation
*/

static constexpr u32 HARDENED_OFFSET = 0x80000000; // 1 << 31

inline proc string uint32_big_endian_to_bytes(uint32 a)
{
    auto r = tstring(sizeof(uint32));

    r[0] = (u8)((a >> 24) & 0xFF);
    r[1] = (u8)((a >> 16) & 0xFF);
    r[2] = (u8)((a >> 8) & 0xFF);
    r[3] = (u8)((a >> 0) & 0xFF);

    return r;
}

inline proc string uint64_big_endian_to_bytes(uint64 a)
{
    auto r = tstring(sizeof(uint64));

    r[0] = (u8)((a >> 56) & 0xFF);
    r[1] = (u8)((a >> 48) & 0xFF);
    r[2] = (u8)((a >> 40) & 0xFF);
    r[3] = (u8)((a >> 32) & 0xFF);
    r[4] = (u8)((a >> 24) & 0xFF);
    r[5] = (u8)((a >> 16) & 0xFF);
    r[6] = (u8)((a >> 8) & 0xFF);
    r[7] = (u8)((a >> 0) & 0xFF);

    return r;
}

proc inline string byte_sequence(uint8 byte, int size)
{
    auto r = tstring(size);
    memset(r.data, byte, size);
    return r;
}

proc string remove_leading_zeros(string v)
{
    if (v.count <= 1) return EMPTY_STRING;

    string r;
    int count = 0;

    For(i, v.count)
    {
        if (v[i] == 0) count += 1;
        else break;
    }

    r.data = v.data + count;
    r.count = v.count - count;
    return r;
}

proc Bip_44_Child_Key create_child_key(string private_key, string chain_code, string public_key, uint32 i)
{
    Bip_44_Child_Key child_key;

    auto index = uint32_big_endian_to_bytes(i);

    auto data = i > 0 ? tjoin({ byte_sequence(0x0, 1), private_key, index }) : tjoin({ public_key, index });

    auto hash = hmac_sha512(chain_code, data);

    const auto C = __crypto.big_int_const;

    auto k = new_big_int<2>(slice(hash, 0, 32));
    defer_free_big_int(k);
    auto ppk = new_big_int<2>(private_key);
    defer_free_big_int(ppk);
    auto cpk = (k + ppk) % C.ecdsa.order_n;
    defer_free_big_int(cpk);

    child_key.private_key = big_int_to_bytes(cpk, 32);
    child_key.chain_code = slice(hash, 32, 32);

    secp256k1_reset_point();
    secp256k1_mul_point_by(cpk);
    child_key.public_key = secp256k1_point_to_bytes(true);

    log_info("%u %s %s %s", i, get_hex(child_key.private_key).data,
        get_hex(child_key.public_key).data, get_hex(child_key.chain_code).data);

    return child_key;
}

proc Wallet::Account create_eth_account(Bip_32_Root_Key root_key, uint32 account_index)
{
    auto h0 = create_child_key(root_key.master_private_key, root_key.chain_code, EMPTY_STRING, 44 + HARDENED_OFFSET);
    auto h1 = create_child_key(h0.private_key, h0.chain_code, h0.public_key, 60 + HARDENED_OFFSET);
    auto h2 = create_child_key(h1.private_key, h1.chain_code, h1.public_key, account_index + HARDENED_OFFSET);
    auto h3 = create_child_key(h2.private_key, h2.chain_code, h2.public_key, 0);
    auto h4 = create_child_key(h3.private_key, h3.chain_code, h3.public_key, 0);

    Wallet::Account acc;
    acc.private_key = h4.private_key;

    auto pk = new_big_int<2>(acc.private_key);
    log_info("root: %s", get_hex(acc.private_key).data);

    secp256k1_reset_point();
    secp256k1_mul_point_by(pk);
    auto uncompressed = secp256k1_point_to_bytes(false);
    log_info("public key: %s", get_hex(uncompressed).data);

    auto keccak = keccak256(uncompressed.data + 1, uncompressed.count - 1);
    log_info("keccak: %s", get_hex(keccak).data);
    acc.address_hex = get_hex(slice(keccak, 12, 20));
    acc.address = get_bytes(acc.address_hex);

    auto eip55 = get_hex(keccak256(acc.address_hex));

    For(i, acc.address_hex.count)
    {
        auto c = acc.address_hex[i];
        if (isalpha(c))
        {
            eip55[i] >= '8' ? acc.address_hex[i] = toupper(c) : acc.address_hex[i] = tolower(c);
        }
    }

    return acc;
}

proc bool is_valid_ethereum_address_format(string addr)
{
    if (addr.count >= 2 && addr[0] == '0' && (addr[1] == 'x' || addr[1] == 'X'))
    {
        addr.data += 2;
        addr.count -= 2;
    }

    if (addr.count != 40)
        return false;

    For(i, addr.count)
    {
        char c = addr[i];
        if (!isxdigit(c))
            return false;
    }

    return true;
}


proc bool is_valid_eip55_checksum(string addr)
{
    if (addr.count >= 2 && addr[0] == '0' && (addr[1] == 'x' || addr[1] == 'X'))
    {
        addr.data += 2;
        addr.count -= 2;
    }

    if (addr.count != 40)
        return false;

    auto lowercase_addr = to_lower_copy(addr, &temp_allocator);

    auto hash_bytes = keccak256(lowercase_addr);
    auto hash_hex = get_hex(hash_bytes);

    For(i, addr.count)
    {
        char addr_char = addr[i];
        char hash_char = hash_hex[i];

        if (isalpha(addr_char))
        {
            int hash_nibble;
            if (hash_char >= '0' && hash_char <= '9')
                hash_nibble = hash_char - '0';
            else if (hash_char >= 'a' && hash_char <= 'f')
                hash_nibble = hash_char - 'a' + 10;
            else if (hash_char >= 'A' && hash_char <= 'F')
                hash_nibble = hash_char - 'A' + 10;
            else
                return false;

            if ((hash_nibble >= 8 && addr_char != toupper(addr_char)) ||
                (hash_nibble < 8 && addr_char != tolower(addr_char)))
            {
                return false;
            }
        }
    }

    return true;
}

proc bool is_valid_eth_address(string addr, bool allow_without_checksum = false)
{
    if (!is_valid_ethereum_address_format(addr))
        return false;

    bool has_upper = false;
    bool has_lower = false;
    For(i, addr.count)
    {
        char c = addr[i];
        if (isalpha(c))
        {
            if (isupper(c))
                has_upper = true;
            else
                has_lower = true;
        }
    }

    if (has_upper && has_lower)
    {
        return is_valid_eip55_checksum(addr);
    }
    else
    {
        return allow_without_checksum;
    }
}

struct Rlp_Buffer
{
    uint8* data;
    int size;
    int count;

    inline uint8& operator[](const int& index)
    {
        Assert_Bounds(index, 0, size);
        Assert_Bounds(index, 0, count);
        return data[index];
    }
};

static constexpr u64 RLP_LIST_ID = 0xC0;
static constexpr u64 RLP_OFFSET = 0x80;
static constexpr u64 RLP_STRING_TRESHOLD = 55;
static constexpr u64 RLP_STRING_PREFIX = 0xB7;
static constexpr u64 RLP_LIST_PREFIX = 0xF7;

proc Rlp_Buffer new_rlp_buffer(int size, Allocator* allocator)
{
    Rlp_Buffer b;
    b.data = allocator->Alloc(size);
    b.size = size;
    b.count = 0;
    return b;
}

proc Rlp_Buffer temp_rlp_buffer(int size) { return new_rlp_buffer(size, &temp_allocator); }

proc void rlp_encode_bytes(Rlp_Buffer& buffer, uint8* value, int size)
{
    if (size == 0)
    {
        Assert(buffer.count + 1 <= buffer.size);
        buffer[buffer.count++] = 0x80;
    }
    else if (size == 1 && value[0] <= 0x7F)
    {
        Assert(buffer.count + 1 <= buffer.size);
        buffer[buffer.count++] = value[0];
    }
    else if (size <= RLP_STRING_TRESHOLD)
    {
        Assert(buffer.count + size + 1 <= buffer.size);
        buffer[buffer.count++] = (uint8)(size + RLP_OFFSET);
        memcpy(buffer.data + buffer.count, value, size);
        buffer.count += size;
    }
    else
    {
        auto len_length = 0;
        auto tmp = size;
        while (tmp != 0)
        {
            len_length += 1;
            tmp >>= 8;
        }

        // 183 plus the length in bytes of the length of the string
        uint8 prefix = (u8)(RLP_STRING_PREFIX + len_length);
        Assert(buffer.count + len_length + size + 1 <= buffer.size);

        buffer[buffer.count++] = prefix;
        for (auto i = len_length - 1; i >= 0; i--)
            buffer[buffer.count++] = (uint8)((size >> (8 * i)) & 0xFF);

        memcpy(buffer.data + buffer.count, value, size);
        buffer.count += size;
    }
}

proc void rlp_encode_list(Rlp_Buffer& buffer, Array<Rlp_Buffer> list)
{
    auto total_size = 0;
    For(i, list.count)
        total_size += list[i].count;

    if (total_size <= RLP_STRING_TRESHOLD)
    {
        Assert(buffer.count + total_size + 1 <= buffer.size);
        buffer[buffer.count++] = (uint8)(total_size + RLP_LIST_ID);
        For(i, list.count)
        {
            memcpy(buffer.data + buffer.count, list[i].data, list[i].count);
            buffer.count += list[i].count;
        }
    }
    else
    {
        auto len_length = 0;
        auto tmp = total_size;
        while (tmp != 0)
        {
            len_length += 1;
            tmp >>= 8;
        }

        // 247 plus the length in bytes of the length of the string
        uint8 prefix = (uint8)(RLP_LIST_PREFIX + len_length);
        Assert(buffer.count + len_length + total_size + 1 <= buffer.size);

        buffer[buffer.count++] = prefix;
        for (auto i = len_length - 1; i >= 0; i--)
            buffer[buffer.count++] = (uint8)((total_size >> (8 * i)) & 0xFF);

        For(i, list.count)
        {
            memcpy(buffer.data + buffer.count, list[i].data, list[i].count);
            buffer.count += list[i].count;
        }
    }
}

inline proc void rlp_encode_uint64(Rlp_Buffer& buffer, uint64 value)
{
    auto bytes = uint64_big_endian_to_bytes(value);
    auto clean = remove_leading_zeros(bytes);
    rlp_encode_bytes(buffer, clean.data, clean.count);
}

inline proc void rlp_encode_big_int(Rlp_Buffer& buffer, Big_Int value)
{
    auto bytes = big_int_to_bytes(value, 32);
    auto clean = remove_leading_zeros(bytes);
    rlp_encode_bytes(buffer, clean.data, clean.count);
}

inline proc void rlp_encode_string(Rlp_Buffer& buffer, string value)
{
    rlp_encode_bytes(buffer, value.data, value.count);
}

struct Eth_Transaction
{
    uint64 nonce;                           // Replay Attack
    uint64 gas_price;                       // Wei (1Eth = 10^18 Wei)
    uint64 gas_limit;                       // Wei (1Eth = 10^18 Wei)
    uint8 recipient[PUBLIC_ADDRESS_SIZE];   // Public Address
    uint64 value;                           // Ether
    string data;                            // Hashed Function Signature
    uint64 v;                               // Recovery ID
    string r;                               // Output Value From ECDSA Signature
    string s;                               // Output Value From ECDSA Signature
};

// https://datatracker.ietf.org/doc/html/rfc6979
proc Big_Int calc_deterministic_ephemeral_key(string private_key, string raw_tx_hash)
{
    auto K = byte_sequence(0, 32);
    auto V = byte_sequence(1, 32);

    auto byte_zero = byte_sequence(0x0, 1);
    auto byte_one = byte_sequence(0x1, 1);

    K = hmac_sha256(K, tjoin({ V, byte_zero, private_key, raw_tx_hash }));

    V = hmac_sha256(K, V);

    K = hmac_sha256(K, tjoin({ V, byte_one, private_key, raw_tx_hash }));
    V = hmac_sha256(K, V);

    K = hmac_sha256(K, V);

    auto k = new_big_int<2>(K);

    const auto C = __crypto.big_int_const;

    assert(k >= C.zero && k <= C.ecdsa.order_n_minus_one);
    return k;
}

proc Eth_Transaction create_eth_transaction(uint64 nonce, Chain_Id chain_id,
    uint64 gas_limit, uint64 gas_price,
    string address, uint64 ether, string data)
{
    Eth_Transaction tx;

    tx.nonce = nonce;
    tx.gas_price = gas_price;
    tx.gas_limit = gas_limit;
    memcpy(tx.recipient, address.data, address.count);
    tx.value = ether;
    tx.data = data;
    tx.v = (u64)chain_id;
    tx.r = byte_sequence(0, 32);
    tx.s = byte_sequence(0, 32);

    return tx;
}

proc string rlp_encode_eth_transaction(Eth_Transaction& tx)
{
    auto num_of_zeros_in_r = 0;
    For(i, tx.r.count)
    {
        if (tx.r[i] == 0) num_of_zeros_in_r += 1;
        else break;
    }
    if (num_of_zeros_in_r)
    {
        tx.r.data += num_of_zeros_in_r;
        tx.r.count -= num_of_zeros_in_r;
    }

    auto num_of_zeros_in_s = 0;
    For(i, tx.s.count)
    {
        if (tx.s[i] == 0) num_of_zeros_in_s += 1;
        else break;
    }
    if (num_of_zeros_in_s)
    {
        tx.s.data += num_of_zeros_in_s;
        tx.s.count -= num_of_zeros_in_s;
    }

    auto buffers = NewArray<Rlp_Buffer>(&temp_allocator, 9);
    array_add(buffers, temp_rlp_buffer(sizeof(u64)));                   // Nonce
    array_add(buffers, temp_rlp_buffer(sizeof(u64)));                   // GasPrice 
    array_add(buffers, temp_rlp_buffer(sizeof(u64)));                   // GasLimit
    array_add(buffers, temp_rlp_buffer(PUBLIC_ADDRESS_SIZE + 1));       // Recipient
    array_add(buffers, temp_rlp_buffer(sizeof(u64)));                   // Value
    array_add(buffers, temp_rlp_buffer(tx.data.count + 2));             // Data
    array_add(buffers, temp_rlp_buffer(sizeof(u64)));                   // V
    array_add(buffers, temp_rlp_buffer(32 - num_of_zeros_in_r + 1));    // R
    array_add(buffers, temp_rlp_buffer(32 - num_of_zeros_in_s + 1));    // S

    auto total_size = 0;
    For(i, buffers.count)
        total_size += buffers[i].size;

    const auto EXTRA = 16;
    auto buffer = temp_rlp_buffer(total_size + EXTRA);

    rlp_encode_uint64(buffers[0], tx.nonce);
    rlp_encode_uint64(buffers[1], tx.gas_price);
    rlp_encode_uint64(buffers[2], tx.gas_limit);
    rlp_encode_bytes(buffers[3], tx.recipient, PUBLIC_ADDRESS_SIZE);
    rlp_encode_uint64(buffers[4], tx.value);
    rlp_encode_string(buffers[5], tx.data);
    rlp_encode_uint64(buffers[6], tx.v);
    rlp_encode_string(buffers[7], tx.r);
    rlp_encode_string(buffers[8], tx.s);

    rlp_encode_list(buffer, buffers);

    string final_buffer;
    final_buffer.data = buffer.data;
    final_buffer.count = buffer.count;

    return final_buffer;
}

static constexpr uint64 CHAIN_OFFSET = 35;

proc void sign_eth_transaction(Eth_Transaction& tx, string private_key, string raw_tx_hash)
{
    auto pk = new_big_int<2>(private_key);
    defer_free_big_int(pk);
    auto z = new_big_int<2>(raw_tx_hash);
    defer_free_big_int(z);
    auto k = calc_deterministic_ephemeral_key(private_key, raw_tx_hash);
    defer_free_big_int(k);
    log_info("K: %s", get_hex(big_int_to_bytes(k, 32)).data);


    secp256k1_reset_point();
    secp256k1_mul_point_by(k);
    auto coords = secp256k1_get_coordinates();
    defer_free_big_int(coords.x);
    defer_free_big_int(coords.y);

    const auto C = __crypto.big_int_const;

    auto r = coords.x % C.ecdsa.order_n;
    defer_free_big_int(r);
    log_info("r: %s", get_hex(big_int_to_bytes(r, 32)).data);

    auto t = (r * pk) % C.ecdsa.order_n;
    defer_free_big_int(t);
    t = (t + z) % C.ecdsa.order_n;
    auto s = mod_inverse(k, C.ecdsa.order_n);
    defer_free_big_int(s);
    s = (s * t) % C.ecdsa.order_n;

    log_info("t: %s", get_hex(big_int_to_bytes(t, 32)).data);
    log_info("s: %s", get_hex(big_int_to_bytes(s, 32)).data);

    bool canonical = true; //see what this is...
    uint64 rec_id = (is_odd(coords.y) ? 0x01 : 0x00) | ((coords.x != r) ? 0x02 : 0x00);

    if (canonical && s > C.ecdsa.order_n_half)
    {
        s = C.ecdsa.order_n_half - s;
        rec_id ^= 0x1;
    }

    tx.v = rec_id + tx.v * 2ULL + CHAIN_OFFSET;
    tx.r = big_int_to_bytes(r, 32);
    tx.s = big_int_to_bytes(s, 32);
}
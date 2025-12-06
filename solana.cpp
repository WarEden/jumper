struct Solana_Account
{
    string seed_32;
    string expanded_private_key_64;
    string public_key_32;
    string address_base58;
};

static constexpr int64 LAMPORTS_PER_SOL = 1000000000;

// m/44'/501'/<account>'/<change>'

proc Bip_44_Child_Key create_sol_child_key(string parent_private_key, string parent_chain_code, uint32 child_index_hardened)
{
    Bip_44_Child_Key child_key;

    auto index = child_index_hardened + HARDENED_OFFSET;
    auto index_be = uint32_big_endian_to_bytes(index);

    auto data = tjoin({ byte_sequence(0x0, 1), parent_private_key, index_be });
    auto hash = hmac_sha512(parent_chain_code, data);

    child_key.private_key = slice(hash, 0, 32);
    child_key.chain_code = slice(hash, 32, 32);
    return child_key;
}

proc Solana_Account create_sol_account(Bip_32_Root_Key root_key, uint32 account_index)
{
    auto h0 = create_sol_child_key(root_key.master_private_key, root_key.chain_code, 44);
    auto h1 = create_sol_child_key(h0.private_key, h0.chain_code, 501);
    auto h2 = create_sol_child_key(h1.private_key, h1.chain_code, account_index);
    auto h3 = create_sol_child_key(h2.private_key, h2.chain_code, 0);

    // auto public = talloc(32);
    // auto expanded_private = talloc(64);

    auto sol_keypair = create_ed25519_keypair_from_seed(h3.private_key);
    string raw_seed, raw_pub;
    extract_ed25519_raw_bytes(sol_keypair, raw_seed, raw_pub);

    auto raw_seed_hex = get_hex(raw_seed);
    auto raw_pub_hex = get_hex(raw_pub);
    auto h3_hex = get_hex(h3.private_key);


    Solana_Account acc = {};
    acc.seed_32 = h3.private_key;
    acc.public_key_32 = raw_pub;
    // acc.address_base58 = base58
    acc.expanded_private_key_64 = tjoin({ h3.private_key, raw_pub });

    auto exp_hex = get_hex(acc.expanded_private_key_64);

    // string input = "80dcd832499df1b940b88a872292757ad165c328b36aaffae9b10c29619c6c832f01c5f14aa0";
    auto enc = base58_encode_to_hex(raw_pub);

    auto priv_enc = base58_encode_to_hex(acc.expanded_private_key_64);


    return acc;
}

proc void create_solana_account()
{
    auto mnemonic = mnemonic_from_entropy_hex("4729f4fc23f8e72c55525a581b62db75d19c18aa79cd2993f844a286d9233f72");
    auto seed = create_seed(mnemonic);
    log_info("seed: %s", get_hex(seed).data);
    auto root_key = create_root_key(seed, SOL_SEED);
    log_info("root private key: %s", get_hex(root_key.master_private_key).data);
    log_info("root chain code: %s", get_hex(root_key.chain_code).data);

    auto acc = create_sol_account(root_key, 0);
}

/*

pubkey: Cs5jhxXdyfdttxHAFbjy1eJTuDMX9UmkxENXmjpte7ts
=================================================================================
Save this seed phrase and your BIP39 passphrase to recover your new keypair:
dilemma brother habit filter stereo liar fortune planet camera glide scrub inhale
=================================================================================


ADDRESS: Cs5jhxXdyfdttxHAFbjy1eJTuDMX9UmkxENXmjpte7ts

*/
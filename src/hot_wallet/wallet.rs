use crate::core::{
    keys::DeviceKeys,
    storage::{PHONE_DEVICE_FILE, hot_db_path, load_device_keys},
};
use anyhow::{Context, Result};
use bdk_bitcoind_rpc::{Emitter, NO_EXPECTED_MEMPOOL_TXS};
use bdk_electrum::{BdkElectrumClient, electrum_client::ElectrumApi};
use bdk_wallet::{KeychainKind, PersistedWallet, SignOptions, Wallet, rusqlite::Connection};
use bitcoin::{Address, Amount, FeeRate, OutPoint, ScriptBuf, Transaction, key::Secp256k1};
use bitcoincore_rpc::Client;
use std::{fs, path::Path};

// Policy proposals reserve multiple receive addresses at once. Allow more than the usual
// twenty-address gap when recovering a phone that has lost its address-index database.
const RECOVERY_STOP_GAP: usize = 100;

pub struct HotWallet {
    pub wallet: PersistedWallet<Connection>,
    db: Connection,
}

/// Leftovers smaller than this stay on the phone: returning them would cost a fee for little.
pub const MIN_LEFTOVER_RETURN_SATS: u64 = 10_000;

// bdk_wallet 3.2 deprecates signing with keys held by the wallet. The behaviour is unchanged, and
// moving to caller-owned signers needs its own reviewed change.
#[allow(deprecated)]
impl HotWallet {
    pub fn open_or_create(data_dir: &Path) -> Result<Self> {
        let keys = load_device_keys(data_dir, PHONE_DEVICE_FILE)?;
        let path = hot_db_path(data_dir);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        make_database_private(&path)
            .with_context(|| format!("could not make {} private", path.display()))?;
        let db = Connection::open(&path)
            .with_context(|| format!("failed to open hot wallet database {}", path.display()))?;
        Self::open_or_create_with_keys(&keys, db)
    }

    pub fn ephemeral(keys: &DeviceKeys) -> Result<Self> {
        Self::open_or_create_with_keys(keys, Connection::open_in_memory()?)
    }

    fn open_or_create_with_keys(keys: &DeviceKeys, mut db: Connection) -> Result<Self> {
        let secp = Secp256k1::new();
        let (external, internal) = keys.hot_private_descriptors(&secp)?;
        let wallet = match Wallet::load()
            .descriptor(KeychainKind::External, Some(external.clone()))
            .descriptor(KeychainKind::Internal, Some(internal.clone()))
            .extract_keys()
            .check_network(keys.network)
            .load_wallet(&mut db)?
        {
            Some(wallet) => wallet,
            None => Wallet::create(external, internal)
                .network(keys.network)
                .create_wallet(&mut db)?,
        };
        db.execute(
            "CREATE TABLE IF NOT EXISTS anzen_sync_state (id INTEGER PRIMARY KEY CHECK (id = 0))",
            [],
        )?;
        Ok(Self { wallet, db })
    }

    pub fn next_receive_address(&mut self) -> Result<Address> {
        let address = self
            .wallet
            .reveal_next_address(KeychainKind::External)
            .address;
        self.wallet.persist(&mut self.db)?;
        Ok(address)
    }

    pub fn next_change_address(&mut self) -> Result<Address> {
        let address = self
            .wallet
            .reveal_next_address(KeychainKind::Internal)
            .address;
        self.wallet.persist(&mut self.db)?;
        Ok(address)
    }

    pub(crate) fn sync_core(&mut self, client: &Client) -> Result<()> {
        let mut emitter = Emitter::new(
            client,
            self.wallet.latest_checkpoint(),
            0,
            NO_EXPECTED_MEMPOOL_TXS,
        );
        while let Some(event) = emitter.next_block()? {
            self.wallet.apply_block_connected_to(
                &event.block,
                event.block_height(),
                event.connected_to(),
            )?;
        }
        let mempool = emitter.mempool()?;
        self.wallet.apply_unconfirmed_txs(mempool.update);
        self.wallet.apply_evicted_txs(mempool.evicted);
        self.wallet.persist(&mut self.db)?;
        Ok(())
    }

    pub(crate) fn sync_electrum<E: ElectrumApi>(
        &mut self,
        client: &BdkElectrumClient<E>,
    ) -> Result<()> {
        client.populate_tx_cache(self.wallet.tx_graph().full_txs().map(|node| node.tx));
        let discovered: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM anzen_sync_state WHERE id = 0)",
            [],
            |row| row.get(0),
        )?;
        if !discovered {
            let update =
                client.full_scan(self.wallet.start_full_scan(), RECOVERY_STOP_GAP, 20, false)?;
            self.wallet.apply_update(update)?;
            self.wallet.persist(&mut self.db)?;
        }
        // Still sync all known addresses: an existing database can contain revealed indices
        // beyond the discovery gap. Ordinary subsequent syncs need only this inexpensive path.
        let request = self.wallet.start_sync_with_revealed_spks();
        let update = client.sync(request, 20, false)?;
        self.wallet.apply_update(update)?;
        self.wallet.persist(&mut self.db)?;
        if !discovered {
            self.db
                .execute("INSERT OR IGNORE INTO anzen_sync_state (id) VALUES (0)", [])?;
        }
        Ok(())
    }

    /// Require address discovery at the next Electrum sync, including when restoring over a
    /// surviving database. The completion marker is written only after a successful persisted sync.
    pub fn request_full_scan(&mut self) -> Result<()> {
        self.db.execute("DELETE FROM anzen_sync_state", [])?;
        Ok(())
    }

    pub fn build_soft_limit_return(
        &mut self,
        authorization_outpoint: OutPoint,
        monthly_limit_sats: u64,
        soft_limit_sats: u64,
        vault_script: ScriptBuf,
    ) -> Result<Option<Transaction>> {
        if soft_limit_sats > monthly_limit_sats {
            anyhow::bail!("soft limit cannot exceed the active monthly limit");
        }
        if self.wallet.get_utxo(authorization_outpoint).is_none() {
            anyhow::bail!(
                "hot wallet does not contain authorization output {authorization_outpoint}"
            );
        }
        if soft_limit_sats == monthly_limit_sats {
            return Ok(None);
        }

        let change_script = self.next_change_address()?.script_pubkey();
        let requested_cold_return = monthly_limit_sats - soft_limit_sats;
        let mut builder = self.wallet.build_tx();
        builder
            .add_utxo(authorization_outpoint)?
            .manually_selected_only()
            .fee_rate(FeeRate::from_sat_per_vb(1).expect("1 sat/vB is valid"))
            .drain_to(change_script);
        if soft_limit_sats == 0 {
            // With a zero soft limit there is no hot remainder from which to pay the child fee.
            // Draining the input to the vault makes the fee come out of the cold return instead.
            builder.drain_to(vault_script);
        } else {
            builder.add_recipient(vault_script, Amount::from_sat(requested_cold_return));
        }
        let mut psbt = builder.finish()?;
        let finalized = self.wallet.sign(&mut psbt, SignOptions::default())?;
        if !finalized {
            anyhow::bail!("BDK could not finalize the soft-limit return transaction");
        }
        let transaction = psbt.extract_tx()?;
        self.wallet.persist(&mut self.db)?;
        Ok(Some(transaction))
    }

    /// Build a child that spends `parent`'s output `vout` (which must pay this wallet) back to a
    /// fresh change address, paying `child_fee` so the parent+child package reaches the target
    /// fee rate. The parent may be unconfirmed and not yet broadcast.
    pub fn build_cpfp_child(
        &mut self,
        parent: &Transaction,
        vout: u32,
        child_fee: Amount,
    ) -> Result<Transaction> {
        self.build_child(parent, vout, child_fee, true)
    }

    /// Like [`Self::build_cpfp_child`], but adds other hot-wallet coins when `parent`'s output is
    /// too small to pay the fee on its own, as a presigned renewal's 330-sat fee-bump output is.
    pub fn build_owned_anchor_child(
        &mut self,
        parent: &Transaction,
        vout: u32,
        child_fee: Amount,
    ) -> Result<Transaction> {
        self.build_child(parent, vout, child_fee, false)
    }

    fn build_child(
        &mut self,
        parent: &Transaction,
        vout: u32,
        child_fee: Amount,
        parent_output_only: bool,
    ) -> Result<Transaction> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default();
        self.wallet.apply_unconfirmed_txs([(parent.clone(), now)]);
        let outpoint = OutPoint {
            txid: parent.compute_txid(),
            vout,
        };
        if self.wallet.get_utxo(outpoint).is_none() {
            anyhow::bail!("parent output {outpoint} does not pay this hot wallet");
        }
        let change_script = self.next_change_address()?.script_pubkey();
        let mut builder = self.wallet.build_tx();
        builder.add_utxo(outpoint)?;
        if parent_output_only {
            builder.manually_selected_only();
        }
        builder.fee_absolute(child_fee).drain_to(change_script);
        let mut psbt = builder.finish()?;
        if !self.wallet.sign(&mut psbt, SignOptions::default())? {
            anyhow::bail!("BDK could not finalize the fee-bump child");
        }
        let transaction = psbt.extract_tx()?;
        self.wallet.persist(&mut self.db)?;
        Ok(transaction)
    }

    /// Build a child that spends the parent's pay-to-anchor output `anchor_vout` plus hot-wallet
    /// coins, paying `child_fee` and returning the rest to this wallet. Used for presigned
    /// transactions with no hot-wallet output, such as the emergency trigger.
    pub fn build_anchor_child(
        &mut self,
        parent: &Transaction,
        anchor_vout: u32,
        child_fee: Amount,
    ) -> Result<Transaction> {
        let anchor = parent
            .output
            .get(anchor_vout as usize)
            .context("parent has no anchor output")?;
        if anchor.script_pubkey != ScriptBuf::new_p2a() {
            anyhow::bail!("parent output {anchor_vout} is not a pay-to-anchor output");
        }
        let outpoint = OutPoint {
            txid: parent.compute_txid(),
            vout: anchor_vout,
        };
        let anchor_input = bitcoin::psbt::Input {
            non_witness_utxo: Some(parent.clone()),
            witness_utxo: Some(anchor.clone()),
            ..Default::default()
        };
        // BDK drops an unconfirmed spend of this wallet's coins when it cannot verify the signature,
        // and a taproot signature covers every input. Record the anchor so the next sync can verify
        // this child instead of treating the coins it spends as still available.
        self.wallet.insert_txout(outpoint, anchor.clone());
        let change_script = self.next_change_address()?.script_pubkey();
        let mut builder = self.wallet.build_tx();
        // P2A is spent with an empty witness: only the zero-length item count.
        builder
            .add_foreign_utxo(outpoint, anchor_input, bitcoin::Weight::from_wu(1))?
            .fee_absolute(child_fee)
            .drain_to(change_script);
        let mut psbt = builder.finish()?;
        let anchor_index = psbt
            .unsigned_tx
            .input
            .iter()
            .position(|input| input.previous_output == outpoint)
            .context("fee-bump child lost its anchor input")?;
        psbt.inputs[anchor_index].final_script_witness = Some(bitcoin::Witness::new());
        if !self.wallet.sign(&mut psbt, SignOptions::default())? {
            anyhow::bail!("BDK could not finalize the anchor fee-bump child");
        }
        let transaction = psbt.extract_tx()?;
        self.wallet.persist(&mut self.db)?;
        Ok(transaction)
    }

    pub fn build_payment(
        &mut self,
        destination: ScriptBuf,
        amount_sats: u64,
    ) -> Result<(Transaction, u64)> {
        if amount_sats == 0 {
            anyhow::bail!("payment amount must be greater than zero");
        }
        let mut builder = self.wallet.build_tx();
        builder
            .add_recipient(destination, Amount::from_sat(amount_sats))
            .fee_rate(FeeRate::from_sat_per_vb(1).expect("1 sat/vB is valid"));
        let mut psbt = builder.finish()?;
        let finalized = self.wallet.sign(&mut psbt, SignOptions::default())?;
        if !finalized {
            anyhow::bail!("BDK could not finalize the hot-wallet payment");
        }
        let transaction = psbt.extract_tx()?;
        let fee_sats = self.wallet.calculate_fee(&transaction)?.to_sat();
        self.wallet.persist(&mut self.db)?;
        Ok((transaction, fee_sats))
    }

    pub fn spendable_sats(&self) -> u64 {
        self.wallet.balance().trusted_spendable().to_sat()
    }

    /// Send every spendable sat above `keep_sats` back to `vault_script`. The fee comes out of
    /// the part that stays on the phone, so the vault receives exactly the leftover. Returns the
    /// transaction, the amount returned and the fee, or `None` when there is nothing worth
    /// returning.
    pub fn build_leftover_return(
        &mut self,
        keep_sats: u64,
        vault_script: ScriptBuf,
    ) -> Result<Option<(Transaction, u64, u64)>> {
        let spendable = self.spendable_sats();
        let leftover = spendable.saturating_sub(keep_sats);
        if leftover < MIN_LEFTOVER_RETURN_SATS {
            return Ok(None);
        }
        let mut builder = self.wallet.build_tx();
        builder
            .add_recipient(vault_script, Amount::from_sat(leftover))
            .fee_rate(FeeRate::from_sat_per_vb(1).expect("1 sat/vB is valid"));
        let mut psbt = builder
            .finish()
            .context("the amount kept on the phone must also cover the fee")?;
        if !self.wallet.sign(&mut psbt, SignOptions::default())? {
            anyhow::bail!("BDK could not finalize the leftover return");
        }
        let transaction = psbt.extract_tx()?;
        let fee_sats = self.wallet.calculate_fee(&transaction)?.to_sat();
        self.wallet.persist(&mut self.db)?;
        Ok(Some((transaction, leftover, fee_sats)))
    }

    /// Move all currently spendable hot coins to the replacement phone. Immature coinbase
    /// outputs cannot be moved yet; rotation retains the old key and database for those coins.
    pub fn build_sweep(&mut self, destination: ScriptBuf) -> Result<Option<Transaction>> {
        let balance = self.wallet.balance();
        if balance.total() == balance.immature {
            return Ok(None);
        }
        let mut builder = self.wallet.build_tx();
        builder
            .drain_wallet()
            .drain_to(destination)
            .fee_rate(FeeRate::from_sat_per_vb(1).expect("1 sat/vB is valid"));
        let mut psbt = builder.finish()?;
        if !self.wallet.sign(&mut psbt, SignOptions::default())? {
            anyhow::bail!("BDK could not finalize the hot-wallet rotation sweep");
        }
        let transaction = psbt.extract_tx()?;
        self.wallet.persist(&mut self.db)?;
        Ok(Some(transaction))
    }
}

/// Create the hot-wallet database owner-only (`0600`) on Unix, and tighten one an earlier version
/// left open. SQLite would otherwise create it with default permissions, letting other accounts
/// on the computer read the wallet's descriptors, addresses and transaction history. SQLite
/// gives its journal files the database file's permissions.
fn make_database_private(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        // Neither truncates nor writes: an existing database is left exactly as it was.
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)?;
        if file.metadata()?.permissions().mode() & 0o077 != 0 {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::initialize;

    #[cfg(unix)]
    #[test]
    fn the_hot_wallet_database_is_owner_only_even_when_it_was_created_open() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;

        let dir = tempfile::tempdir().unwrap();
        initialize(dir.path()).unwrap();
        let path = hot_db_path(dir.path());
        let first_receive = {
            let mut hot = HotWallet::open_or_create(dir.path()).unwrap();
            hot.next_receive_address().unwrap()
        };
        assert_eq!(mode(&path), 0o600);

        // A database an earlier version left readable by others keeps its wallet state.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let mut reopened = HotWallet::open_or_create(dir.path()).unwrap();
        assert_eq!(mode(&path), 0o600);
        assert_ne!(first_receive, reopened.next_receive_address().unwrap());
    }

    #[test]
    fn bdk_hot_wallet_persists_external_and_change_derivation() {
        let dir = tempfile::tempdir().unwrap();
        initialize(dir.path()).unwrap();
        let (first_receive, first_change) = {
            let mut hot = HotWallet::open_or_create(dir.path()).unwrap();
            (
                hot.next_receive_address().unwrap(),
                hot.next_change_address().unwrap(),
            )
        };
        assert_ne!(first_receive, first_change);

        let mut reopened = HotWallet::open_or_create(dir.path()).unwrap();
        assert_ne!(first_receive, reopened.next_receive_address().unwrap());
        assert_ne!(first_change, reopened.next_change_address().unwrap());
    }

    #[test]
    fn zero_value_hot_payment_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        initialize(dir.path()).unwrap();
        let mut hot = HotWallet::open_or_create(dir.path()).unwrap();
        assert!(hot.build_payment(ScriptBuf::new(), 0).is_err());
    }

    /// A transaction with no wallet inputs that pays `outputs`.
    fn external_transaction(outputs: Vec<bitcoin::TxOut>) -> Transaction {
        Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: OutPoint::new(bitcoin::hashes::Hash::all_zeros(), 7),
                ..Default::default()
            }],
            output: outputs,
        }
    }

    fn pay(script_pubkey: ScriptBuf, sats: u64) -> bitcoin::TxOut {
        bitcoin::TxOut {
            value: Amount::from_sat(sats),
            script_pubkey,
        }
    }

    /// What an Electrum sync that found `transaction` in the mempool applies.
    fn mempool_update(transaction: &Transaction, seen_at: u64) -> bdk_wallet::Update {
        let mut update = bdk_wallet::Update::default();
        update.tx_update.txs.push(transaction.clone().into());
        update
            .tx_update
            .seen_ats
            .insert((transaction.compute_txid(), seen_at));
        update
    }

    #[test]
    fn a_forged_unconfirmed_spend_from_the_chain_server_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        initialize(dir.path()).unwrap();
        let mut hot = HotWallet::open_or_create(dir.path()).unwrap();
        let receive = hot.next_receive_address().unwrap().script_pubkey();
        let funding = external_transaction(vec![pay(receive, 100_000)]);
        let coin = OutPoint::new(funding.compute_txid(), 0);
        hot.wallet
            .apply_update(mempool_update(&funding, 1))
            .unwrap();
        assert!(hot.wallet.get_utxo(coin).is_some());

        let (payment, _) = hot.build_payment(ScriptBuf::new_p2a(), 40_000).unwrap();
        // The server redirects the payment; the signature no longer matches the outputs.
        let mut forged = payment.clone();
        forged.output[0].script_pubkey = ScriptBuf::new_op_return([0_u8; 4]);
        for transaction in [&forged, &{
            let mut unsigned = forged.clone();
            unsigned.input[0].witness = bitcoin::Witness::new();
            unsigned
        }] {
            hot.wallet
                .apply_update(mempool_update(transaction, 2))
                .unwrap();
            hot.wallet.apply_unconfirmed_txs([(transaction.clone(), 2)]);
            assert!(hot.wallet.get_utxo(coin).is_some());
        }

        // The phone's real, correctly signed payment is still accepted.
        hot.wallet
            .apply_update(mempool_update(&payment, 3))
            .unwrap();
        assert!(hot.wallet.get_utxo(coin).is_none());
    }

    #[test]
    fn the_phones_own_anchor_child_is_recognized_before_it_confirms() {
        let dir = tempfile::tempdir().unwrap();
        initialize(dir.path()).unwrap();
        let mut hot = HotWallet::open_or_create(dir.path()).unwrap();
        let receive = hot.next_receive_address().unwrap().script_pubkey();
        let funding = external_transaction(vec![pay(receive, 100_000)]);
        let coin = OutPoint::new(funding.compute_txid(), 0);
        hot.wallet.apply_unconfirmed_txs([(funding, 1)]);
        let parent = external_transaction(vec![pay(ScriptBuf::new_p2a(), 240)]);
        let child = hot
            .build_anchor_child(&parent, 0, Amount::from_sat(1_000))
            .unwrap();
        assert!(
            child
                .input
                .iter()
                .any(|input| input.previous_output == coin)
        );

        // The next command reopens the wallet from disk and finds the child in the mempool.
        drop(hot);
        let mut hot = HotWallet::open_or_create(dir.path()).unwrap();
        hot.wallet.apply_update(mempool_update(&child, 2)).unwrap();
        assert!(
            hot.wallet.get_utxo(coin).is_none(),
            "coins the fee-bump child spends must not look available"
        );
    }
}

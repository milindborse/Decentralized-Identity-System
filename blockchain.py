import hashlib
import json
import time
from datetime import datetime
import os


class Block:
    def __init__(self, index, timestamp, data, previous_hash):
        self.index = index
        self.timestamp = timestamp
        self.data = data
        self.previous_hash = previous_hash
        self.hash = self.calculate_hash()

    def calculate_hash(self):
        block_string = json.dumps({
            "index": self.index,
            "timestamp": self.timestamp,
            "data": self.data,
            "previous_hash": self.previous_hash
        }, sort_keys=True)
        return hashlib.sha256(block_string.encode()).hexdigest()

    def to_dict(self):
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "data": self.data,
            "previous_hash": self.previous_hash,
            "hash": self.hash
        }


class Blockchain:
    def __init__(self, ledger_file='data/ledger.json'):
        self.ledger_file = ledger_file
        self.chain = []
        self._ensure_data_directory()
        self._load_chain()

    def _ensure_data_directory(self):
        os.makedirs('data', exist_ok=True)

    def _load_chain(self):
        if os.path.exists(self.ledger_file):
            try:
                with open(self.ledger_file, 'r') as f:
                    chain_data = json.load(f)
                    self.chain = chain_data
            except (json.JSONDecodeError, FileNotFoundError):
                self._create_genesis_block()
        else:
            self._create_genesis_block()

    def _save_chain(self):
        with open(self.ledger_file, 'w') as f:
            json.dump(self.chain, f, indent=2)

    def _create_genesis_block(self):
        genesis_block = Block(0, str(datetime.now()), {
            "type": "genesis",
            "message": "Genesis Block - DID System Initialized"
        }, "0")
        self.chain = [genesis_block.to_dict()]
        self._save_chain()

    def get_latest_block(self):
        return self.chain[-1] if self.chain else None

    def add_block(self, data):
        latest_block = self.get_latest_block()
        if latest_block is None:
            self._create_genesis_block()
            latest_block = self.get_latest_block()
        
        if latest_block is None:
            raise RuntimeError("Failed to create genesis block")
        
        new_block = Block(
            index=latest_block['index'] + 1,
            timestamp=str(datetime.now()),
            data=data,
            previous_hash=latest_block['hash']
        )
        self.chain.append(new_block.to_dict())
        self._save_chain()
        return new_block.to_dict()

    def is_chain_valid(self):
        for i in range(1, len(self.chain)):
            current_block = self.chain[i]
            previous_block = self.chain[i - 1]

            block_for_hash = Block(
                current_block['index'],
                current_block['timestamp'],
                current_block['data'],
                current_block['previous_hash']
            )
            
            if current_block['hash'] != block_for_hash.calculate_hash():
                return False

            if current_block['previous_hash'] != previous_block['hash']:
                return False

        return True

    def get_chain(self):
        return self.chain

    def get_block_by_index(self, index):
        for block in self.chain:
            if block['index'] == index:
                return block
        return None

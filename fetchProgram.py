from solana.rpc.api import Client
from solders.pubkey import Pubkey

client = Client("https://api.mainnet-beta.solana.com")

# Program address
program_id = Pubkey.from_string("CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK")

# Get account info to find program data address
response = client.get_account_info(program_id)

if response.value and response.value.owner:
    owner = response.value.owner
    print(f"Owner: {owner}")
    
    # For upgradeable programs, derive the program data account
    # The program data address is stored in the account data
    account_data = response.value.data
    
    # For BPF Upgradeable Loader programs, bytes 4-36 contain the ProgramData address
    if len(account_data) >= 36:
        program_data_pubkey = Pubkey(bytes(account_data[4:36]))
        print(f"Program data account: {program_data_pubkey}")
        
        # Get the actual program bytecode
        program_data_response = client.get_account_info(program_data_pubkey)
        
        if program_data_response.value:
            # Skip the first 45 bytes (metadata), rest is the actual program
            program_bytes = program_data_response.value.data[45:]
            
            with open("program_code.bin", "wb") as f:
                f.write(program_bytes)
            
            with open("program_code.hex", "w") as f:
                f.write(program_bytes.hex())
            
            print(f"Program code saved. Size: {len(program_bytes)} bytes")

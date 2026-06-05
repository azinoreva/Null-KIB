#!/usr/bin/env python
"""
Script to generate the root user's encrypted token.
This should only be run once during initial setup.

Output: user_id (UUID) and encrypted_token that can be used to authenticate as root.
"""

import sys
import asyncio
import os
from pathlib import Path
from uuid import uuid4

# Add the parent directory to path so we can import app modules
sys.path.insert(0, str(Path(__file__).parent.parent))

from app.utility.config import settings
from app.utility.auth import create_encrypted_token


async def create_root_user():
    """Generate root user encrypted token with UUID."""
    
    # Validate required settings
    if not settings.root_password:
        print("ERROR: ROOT_PASSWORD not set in .env")
        return False
    
    if len(settings.root_password) > 15:
        print("ERROR: ROOT_PASSWORD must be max 15 characters")
        return False
    
    if len(settings.root_password) < 6:
        print("ERROR: ROOT_PASSWORD must be at least 6 characters")
        return False
    
    try:
        # Generate UUID for root user (36 characters)
        root_user_id = str(uuid4())
        
        print("Generating root user encrypted token...")
        print(f"User ID: {root_user_id}")
        
        # Create encrypted token
        token_data = await create_encrypted_token(
            root_user_id,
            settings.root_password
        )
        
        print("\n" + "="*80)
        print("ROOT USER CREATED SUCCESSFULLY")
        print("="*80)
        print(f"\nUser ID: {token_data['user_id']}")
        print(f"Encrypted Token: {token_data['token']}")
        print(f"Salt Version: {token_data['salt_version']}")
        print("\nSave these credentials securely!")
        print("="*80 + "\n")
        
        return True
        
    except Exception as e:
        print(f"ERROR: Failed to create root user: {str(e)}")
        return False


if __name__ == "__main__":
    success = asyncio.run(create_root_user())
    sys.exit(0 if success else 1)

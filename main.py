
import os
import pathlib
import secrets
from cryptexa import FolderEncryptor
from config import SOURCE_FOLDER, ENCRYPTION_PASSWORD
from database import get_session, FileRecord, FileStatus, FileStatus
from uploader import upload_file_to_hf

def scan_folder_and_populate_db():
    if not all([SOURCE_FOLDER, ENCRYPTION_PASSWORD]):
        print("[ERROR] Please set SOURCE_FOLDER and ENCRYPTION_PASSWORD in your .env file.")
        return

    encryptor = FolderEncryptor(ENCRYPTION_PASSWORD)
    session = get_session()
    input_path = pathlib.Path(SOURCE_FOLDER)

    for root, _, files in os.walk(input_path):
        for file in files:
            full_path = pathlib.Path(root) / file
            rel_path = full_path.relative_to(input_path)

            # Check if the file already exists in the database
            existing_record = session.query(FileRecord).filter_by(
                file_key=file,
                file_path=str(rel_path.parent)
            ).first()

            if not existing_record:
                # Encrypt file and path names
                salt = secrets.token_bytes(16)
                key = encryptor.derive_key(ENCRYPTION_PASSWORD, salt)
                encrypted_file_key = encryptor.encrypt_name(file, key)
                encrypted_rel_parts = [encryptor.encrypt_name(part, key) for part in rel_path.parent.parts]
                encrypted_file_path = str(pathlib.Path(*encrypted_rel_parts))

                # Create a database record
                file_record = FileRecord(
                    file_key=file,
                    file_path=str(rel_path.parent),
                    encrypted_file_key=encrypted_file_key,
                    encrypted_file_path=encrypted_file_path,
                )
                session.add(file_record)
                session.commit()
                print(f"[INFO] Added {file} to the database.")

    session.close()

def upload_pending_files():
    if not all([SOURCE_FOLDER, ENCRYPTION_PASSWORD]):
        print("[ERROR] Please set SOURCE_FOLDER and ENCRYPTION_PASSWORD in your .env file.")
        return

    encryptor = FolderEncryptor(ENCRYPTION_PASSWORD)
    session = get_session()

    pending_files = session.query(FileRecord).filter_by(status=FileStatus.PENDING).all()

    for file_record in pending_files:
        full_path = pathlib.Path(SOURCE_FOLDER) / file_record.file_path / file_record.file_key

        # Encrypt file content
        salt = secrets.token_bytes(16)
        key = encryptor.derive_key(ENCRYPTION_PASSWORD, salt)
        with full_path.open('rb') as f:
            plaintext = f.read()
        nonce = secrets.token_bytes(12)
        ciphertext = encryptor.encrypt_name(plaintext.hex(), key)

        # Upload the file
        encrypted_data = salt + nonce + ciphertext.encode()
        upload_file_to_hf(file_record.id, encrypted_data)

    session.close()

def main():
    scan_folder_and_populate_db()
    upload_pending_files()

if __name__ == "__main__":
    main()

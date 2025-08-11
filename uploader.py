import os
import io
import pathlib
from tenacity import retry, stop_after_attempt, wait_fixed
from huggingface_hub import HfApi, HfFolder

from config import HF_TOKEN, HF_REPO_ID, HF_REPO_TYPE
from database import get_session, FileRecord, FileStatus

@retry(stop=stop_after_attempt(3), wait=wait_fixed(2))
def upload_file_to_hf(file_record_id: int, encrypted_data: bytes):
    session = get_session()
    file_record = session.query(FileRecord).filter_by(id=file_record_id).first()

    if not file_record:
        print(f"[ERROR] File record with id {file_record_id} not found.")
        return

    try:
        api = HfApi()
        repo_path = (pathlib.Path(file_record.encrypted_file_path) / file_record.encrypted_file_key).as_posix()

        api.upload_file(
            path_or_fileobj=io.BytesIO(encrypted_data),
            path_in_repo=repo_path,
            repo_id=HF_REPO_ID,
            repo_type=HF_REPO_TYPE,
            token=HF_TOKEN,
        )

        file_record.status = FileStatus.UPLOADED
        session.commit()
        print(f"[SUCCESS] Uploaded {file_record.file_key} to {repo_path}")

    except Exception as e:
        print(f"[ERROR] Failed to upload {file_record.file_key}: {e}")
        file_record.status = FileStatus.FAILED
        session.commit()
        raise
    finally:
        session.close()


def upload_folder_to_hf(folder_path: str):
    """
    Uploads an entire folder to the Hugging Face Hub.
    """
    api = HfApi()
    try:
        print(f"Uploading folder '{folder_path}' to the repository...")
        api.upload_folder(
            folder_path=folder_path,
            repo_id=HF_REPO_ID,
            repo_type=HF_REPO_TYPE,
            token=HF_TOKEN,
            path_in_repo=".",
        )
        print(f"[SUCCESS] Uploaded folder '{folder_path}'")
    except Exception as e:
        print(f"[ERROR] Failed to upload folder '{folder_path}': {e}")

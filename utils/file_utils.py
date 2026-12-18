
from uuid import uuid4
from werkzeug.utils import secure_filename


def allowed_file(filename, allowed_extensions):

    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower()
        in allowed_extensions
    )


def safe_display_name(filename):

    cleaned = secure_filename(filename)

    if not cleaned:
        raise ValueError("Invalid filename.")

    return cleaned


def generate_storage_name():

    return f"{uuid4().hex}.bin"

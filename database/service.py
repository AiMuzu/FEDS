
from sqlalchemy import select, func
from werkzeug.utils import secure_filename

from database.models import db, Operation


def record_operation(
    operation,
    filename,
    file_size,
    status,
    *,
    is_demo
):

    if operation not in ("encrypt", "decrypt"):
        raise ValueError("Invalid operation type.")

    if status not in ("success", "failed"):
        raise ValueError("Invalid operation status.")

    if (
        type(file_size) is not int
        or not 0 <= file_size <= 2**63 - 1
    ):
        raise ValueError("Invalid file size.")

    if type(is_demo) is not bool:
        raise ValueError("Invalid demonstration flag.")

    if not isinstance(filename, str) or len(filename) > 255:
        raise ValueError("Invalid filename.")

    # Remove directory information
    filename = secure_filename(
        filename.replace("\\", "/").rsplit("/", 1)[-1]
    )

    if not filename or len(filename) > 255:
        raise ValueError("Invalid filename.")

    row = Operation(
        operation=operation,
        filename=filename,
        file_size=file_size,
        status=status,
        is_demo=is_demo
    )

    db.session.add(row)

    try:
        db.session.commit()

    except Exception:
        db.session.rollback()
        raise

    return row


def recent_operations(limit=50):

    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError(
            "Limit must be between 1 and 100."
        )

    stmt = (
        select(Operation)
        .order_by(
            Operation.created_at.desc(),
            Operation.id.desc()
        )
        .limit(limit)
    )

    return db.session.scalars(stmt).all()


def find_by_filename(filename):

    if not isinstance(filename, str) or len(filename) > 255:
        raise ValueError("Invalid filename search.")

    stmt = (
        select(Operation)
        .where(Operation.filename == filename)
        .limit(100)
    )

    return db.session.scalars(stmt).all()


def operation_statistics(is_demo=False):

    if type(is_demo) is not bool:
        raise ValueError("Invalid demonstration flag.")

    stmt = (
        select(
            Operation.operation,
            Operation.status,
            func.count(Operation.id)
        )
        .where(Operation.is_demo == is_demo)
        .group_by(
            Operation.operation,
            Operation.status
        )
    )

    counts = {
        (op, status): count
        for op, status, count
        in db.session.execute(stmt)
    }

    return {
        "encrypted": counts.get(
            ("encrypt", "success"), 0
        ),

        "decrypted": counts.get(
            ("decrypt", "success"), 0
        ),

        "failed": sum(
            count
            for (op, status), count in counts.items()
            if status == "failed"
        )
    }

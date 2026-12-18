
from datetime import datetime, timezone
from sqlalchemy import CheckConstraint, Index
from . import db


def utc_now():
    return datetime.now(timezone.utc).isoformat(
        timespec="microseconds"
    )


class Operation(db.Model):

    __tablename__ = "operations"

    id = db.Column(
        db.Integer,
        primary_key=True
    )

    operation = db.Column(
        db.String(10),
        nullable=False
    )

    filename = db.Column(
        db.String(255),
        nullable=False
    )

    file_size = db.Column(
        db.Integer,
        nullable=False
    )

    status = db.Column(
        db.String(10),
        nullable=False
    )

    created_at = db.Column(
        db.String(32),
        nullable=False,
        default=utc_now
    )

    is_demo = db.Column(
        db.Boolean(create_constraint=True),
        nullable=False,
        default=False
    )

    __table_args__ = (

        CheckConstraint(
            "operation IN ('encrypt', 'decrypt')",
            name="ck_operation_type"
        ),

        CheckConstraint(
            "status IN ('success', 'failed')",
            name="ck_operation_status"
        ),

        CheckConstraint(
            "file_size >= 0",
            name="ck_file_size"
        ),

        CheckConstraint(
            "length(filename) BETWEEN 1 AND 255",
            name="ck_filename_length"
        ),

        Index(
            "ix_operations_time",
            "created_at",
            "id"
        ),
    )

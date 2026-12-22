from pathlib import Path
from io import BytesIO
from secrets import token_hex
from hmac import compare_digest

from flask import (
    Flask,
    jsonify,
    render_template,
    request,
    session,
    send_file,
)

from werkzeug.exceptions import HTTPException

from werkzeug.utils import secure_filename
from cryptography.exceptions import InvalidTag

from encryption.encrypt import encrypt_bytes
from encryption.decrypt import decrypt_bytes

from config import Config

from security import (
    SlidingWindowLimiter,
    origin_allowed,
    ensure_private_storage,
    apply_security_headers,
)

from sqlalchemy.engine import URL
from sqlalchemy import select

from database.models import db, Operation

from database.service import (
    record_operation,
    recent_operations,
    operation_statistics,
)

def create_app(test_config=None):

    app = Flask(__name__)

    # --------------------------------------------------
    # Application configuration
    # --------------------------------------------------

    app.config.from_object(Config)
    app.config['SECRET_KEY']=(
        app.config.get('SECRET_KEY')or token_hex(32)
    )

    app.config.update(
        SECRET_KEY=token_hex(32),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE='Strict',
        SESSION_COOKIE_SECURE=False,
        TRUSTED_HOSTS=[
            'localhost',
            '127.0.0.1',
            '[::1]'
        ],
        MAX_FORM_MEMORY_SIZE=128 * 1024,
        MAX_FORM_PARTS=8,
        CRYPTO_RATE_LIMIT=30,
        CRYPTO_RATE_WINDOW=60,
        CRYPTO_CONCURRENCY=2,
    )

    if test_config is not None:
        app.config.update(test_config)

    # --------------------------------------------------
    # Rate limiter
    # --------------------------------------------------

    limiter = SlidingWindowLimiter(
        maximum=app.config['CRYPTO_RATE_LIMIT'],
        window=app.config['CRYPTO_RATE_WINDOW']
    )

    # --------------------------------------------------
    # Storage configuration
    # --------------------------------------------------

    app.config['MAX_CONTENT_LENGTH'] = (
        app.config['MAX_FILE_SIZE'] + 53 + 1024 * 1024
    )

    root = ensure_private_storage(
    app.config['STORAGE_ROOT'],
    app.static_folder
    )

    # --------------------------------------------------
    #Configure storage directories
     # --------------------------------------------------

    app.config.update(
        UPLOAD_FOLDER=str(root / 'uploads'),
        ENCRYPTED_FOLDER=str(root / 'encrypted_files'),
        DECRYPTED_FOLDER=str(root / 'decrypted_files'),
    )
    # --------------------------------------------------
    #Create operation folders
     # --------------------------------------------------
     
    for folder in (
        'uploads',
        'encrypted_files',
        'decrypted_files'
    ):

        (root / folder).mkdir(
            parents=True,
            exist_ok=True,
            mode=0o700
        )

    # --------------------------------------------------
    # Database configuration
    # --------------------------------------------------

    if not (test_config or {}).get('SQLALCHEMY_DATABASE_URI'):

        app.config['SQLALCHEMY_DATABASE_URI'] = URL.create(
            'sqlite',
            database=str(
                (root / 'operations.db').resolve()
            )
        )

    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
    app.config['SQLALCHEMY_ECHO'] = False

    db.init_app(app)

    with app.app_context():
        db.create_all()

    # --------------------------------------------------
    # Demo records
    # --------------------------------------------------

    @app.cli.command('seed-demo')
    def seed_demo():

        existing = db.session.scalar(
            select(Operation.id)
            .where(Operation.is_demo.is_(True))
            .limit(1)
        )

        if existing is not None:
            print('Demo records already exist.')
            return

        for operation, filename, size, status in (
            ('encrypt', 'sample.txt', 128, 'success'),
            ('decrypt', 'sample.txt.enc', 181, 'success'),
            ('decrypt', 'wrong-password.enc', 181, 'failed'),
        ):

            record_operation(
                operation,
                filename,
                size,
                status,
                is_demo=True
            )

        print('Demo records added.')

    # --------------------------------------------------
    # Common template context
    # --------------------------------------------------

    @app.context_processor
    def common_context():

        return dict(
            app_name=app.config['APP_NAME'],
            version=app.config['APP_VERSION'],
            bootstrap_ready=(
                Path(app.static_folder)
                / 'vendor/bootstrap.min.css'
            ).is_file()
        )

    # --------------------------------------------------
    # Preview endpoint
    # --------------------------------------------------

    @app.get('/preview')
    def preview():

        return jsonify(
            error='Preview is not available.'
        ), 404

    # --------------------------------------------------
    # Dashboard
    # --------------------------------------------------

    @app.get('/')
    def home():

        return render_template(
            'index.html',
            stats=operation_statistics(),
            demo_stats=operation_statistics(is_demo=True),
            records=recent_operations(5)
        )

    # --------------------------------------------------
    # Encryption and Decryption processing
    # --------------------------------------------------

    def operation_page(operation):

        is_encrypt = operation == 'encrypt'

        extensions = (
            sorted({
                e.lower().lstrip('.')
                for e in app.config['ALLOWED_EXTENSIONS']
            } - {'enc'})
            if is_encrypt
            else ['enc']
        )

        limit = (
            app.config['MAX_FILE_SIZE']
            + (0 if is_encrypt else 53)
        )

        # CSRF session token
        if 'csrf_token' not in session:
            session['csrf_token'] = token_hex(32)

        # Page response helper
        def page(error=None, status=200):

            return (
                render_template(
                    operation + '.html',
                    error=error,
                    csrf_token=session['csrf_token'],
                    accept=','.join(
                        '.' + e for e in extensions
                    ),
                    max_bytes=limit
                ),
                status
            )

        # GET and HEAD requests
        if request.method in ('GET', 'HEAD'):
            return page()

        # --------------------------------------------------
        # Origin validation
        # --------------------------------------------------
        app.logger.warning(
            "ORIGIN DEBUG: origin=%r, sec_fetch_site=%r, expected=%r",
            request.headers.get('Origin'),
            request.headers.get('Sec-Fetch-Site'),
            request.host_url.rstrip('/')
        )
        
        if not origin_allowed(
            request.headers.get('Origin'),
            request.headers.get('Sec-Fetch-Site'),
            request.host_url.rstrip('/')
        ):

            return jsonify(
                error='Cross-origin request rejected.'
            ), 403

        # --------------------------------------------------
        # CSRF validation
        # --------------------------------------------------

        tokens = request.form.getlist('csrf_token')

        if (
            len(tokens) != 1
            or not tokens[0].isascii()
            or not compare_digest(
                tokens[0],
                session['csrf_token']
            )
        ):

            return page(
                'Invalid security token. Reload the page and try again.',
                405
            )

        # --------------------------------------------------
        # File and password validation
        # --------------------------------------------------

        files = request.files.getlist('file')
        passwords = request.form.getlist('password')

        app.logger.warning(
            "DEBUG: files=%s, password=%s, csrf_count=%s",
            len(files),
            len(passwords),
            len(request.form.getlist('csrf_token'))
        )

        if len(files) != 1 or len(passwords) != 1:

            return page(
                'Select one file and enter a passphrase.',
                400
            )

        upload = files[0]
        password = passwords[0]

        # --------------------------------------------------
        # Secure filename
        # --------------------------------------------------

        filename = secure_filename(
            (upload.filename or '')
            .replace(chr(92), '/')
            .rsplit('/', 1)[-1]
        )

        if not filename or len(filename) > (
            251 if is_encrypt else 255
        ):

            return page(
                'Invalid or excessively long filename.',
                400
            )

        # --------------------------------------------------
        # Extension validation
        # --------------------------------------------------

        ext = Path(filename).suffix.lower().lstrip('.')

        if ext not in extensions:

            return page(
                'Unsupported file extension.',
                400
            )

        # --------------------------------------------------
        # Password validation
        # --------------------------------------------------

        if (
            not password
            or len(password.encode('utf-8')) > 1024
        ):

            return page(
                'Enter a valid passphrase.',
                400
            )

        if is_encrypt:

            confirm_passwords = request.form.getlist(
                'confirm_password'
            )

            if (
                len(password) < 12
                or confirm_passwords != [password]
            ):

                return page(
                    'Use at least 12 characters and matching passphrases.',
                    400
                )

        # --------------------------------------------------
        # Read uploaded file
        # --------------------------------------------------

        data = upload.stream.read(limit + 1)

        if len(data) > limit:

            return page(
                'File exceeds the size limit.',
                413
            )

        # --------------------------------------------------
        # Encryption / Decryption
        # --------------------------------------------------

        try:

            if is_encrypt:
                output = encrypt_bytes(data, password)

            else:
                output = decrypt_bytes(data, password)

        except (ValueError, InvalidTag):

            try:

                record_operation(
                    operation,
                    filename,
                    len(data),
                    'failed',
                    is_demo=False
                )

            except Exception:

                db.session.rollback()

                return page(
                    'Activity database unavailable.',
                    503
                )

            return page(
                'File processing failed. Check the passphrase and file format.',
                400
            )

        except Exception:

            app.logger.exception(
                'File processing error'
            )

            return page(
                'An internal file processing error occurred.',
                500
            )

        # --------------------------------------------------
        # Download filename
        # --------------------------------------------------

        if is_encrypt:

            download_name = filename + '.enc'

        else:

            download_name = (
                filename[:-4] or 'recovered.bin'
            )

        download_name = (
            secure_filename(download_name)
            or 'recovered.bin'
        )

        # --------------------------------------------------
        # Prepare download response
        # --------------------------------------------------

        try:

            response = send_file(
                BytesIO(output),
                mimetype='application/octet-stream',
                as_attachment=True,
                download_name=download_name,
                conditional=False,
                etag=False,
                max_age=0
            )

            response.headers['Cache-Control'] = 'no-store'
            response.headers['X-Content-Type-Options'] = 'nosniff'

        except Exception:

            app.logger.exception(
                'Download response creation failed'
            )

            return page(
                'Unable to prepare the file download.',
                500
            )

        # --------------------------------------------------
        # Record successful operation
        # --------------------------------------------------

        try:

            record_operation(
                operation,
                filename,
                len(data),
                'success',
                is_demo=False
            )

        except Exception:

            db.session.rollback()
            response.close()

            return page(
                'Activity database unavailable. Try again later.',
                503
            )

        return response

    # --------------------------------------------------
    # Encryption route
    # --------------------------------------------------

    @app.route('/encrypt', methods=['GET', 'POST'])
    def encrypt_page():

        if request.method == 'POST':

            allowed = limiter.allow(
                request.remote_addr or 'unknown'
            )

            if not allowed:

                return jsonify(
                    error='Too many requests.'
                ), 429

        return operation_page('encrypt')

    # --------------------------------------------------
    # Decryption route
    # --------------------------------------------------

    @app.route('/decrypt', methods=['GET', 'POST'])
    def decrypt_page():

        if request.method == 'POST':

            allowed = limiter.allow(
                request.remote_addr or 'unknown'
            )

            if not allowed:

                return jsonify(
                    error='Too many requests.'
                ), 429

        return operation_page('decrypt')

    # --------------------------------------------------
    # Activity history
    # --------------------------------------------------

    @app.get('/history')
    def history():

        return render_template(
            'history.html',
            records=recent_operations()
        ) 
    
    # --------------------------------------------------
    # Active Security
    # --------------------------------------------------

    @app.get('/active-security')
    def active_security():

      return render_template(
        'security.html'
    )

    # --------------------------------------------------
    # Health check
    # --------------------------------------------------

    @app.get('/health')
    def health():

        return jsonify(
            status='running',
            version=app.config['APP_VERSION']
        )

    # --------------------------------------------------
    # Bad Request Hendler
    # --------------------------------------------------

    @app.errorhandler(400)
    def bad_request(error):

        app.logger.warning(
        "Bad request: path=%s,reason=%s",
        request.path,
        error.description
        )

        return jsonify(
            error="invalid request. Check the submitted form data"
        ),400
    
    @app.errorhandler(413)
    def request_too_large(error):

        return jsonify(
            error='Request exceeds the allowed size.'
        ), 413
    
    # --------------------------------------------------
    # Safe internal error handler
    # --------------------------------------------------

    @app.errorhandler(Exception)
    def safe_internal_error(error):

        # Preserve HTTP error status and response
        if isinstance(error, HTTPException):
            return error

        # Log unexpected internal errors
        app.logger.exception(
            "security_event=internal_error"
        )

        # Return a safe error response
        return jsonify(
            error="An internal error occurred."
        ), 500

    # --------------------------------------------------
    # Security headers
    # --------------------------------------------------

    @app.after_request
    def add_security_headers(response):

        #Apply existing security headers first
        response=apply_security_headers(response)

        if request.path in ('/encrypt', '/decrypt'):
           form_action = "'self'"
        else:
            form_action = "'none'"
        

        response.headers['Content-Security-Policy'] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data:; "
            "object-src 'none'; "
            "base-uri 'none'; "
            "frame-ancestors 'none'; "
            f"form-action {form_action}; "
            "connect-src 'self'"
        )

        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['Referrer-Policy'] = 'no-referrer'

    # --------------------------------------------------
     # Additional Security Headers
    # --------------------------------------------------

        response.headers['Permissions-Policy'] = (
        'camera=(), microphone=(), geolocation=()'
        )

        response.headers['Cross-Origin-Resource-Policy'] = (
        'same-origin'
        )
        response.headers['Cross-Origin-Opener-Policy'] = (
        'same-origin'
        )
        response.headers['Cache-Control'] = 'no-store'

        return response

    return app


# ------------------------------------------------------
# Run application
# ------------------------------------------------------

if __name__ == '__main__':

    create_app().run(
        host='127.0.0.1',
        port=5000,
        debug=False
    )
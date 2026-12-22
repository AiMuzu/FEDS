from flask import Blueprint, render_template, jsonify, current_app

main_bp = Blueprint('main', __name__)

@main_bp.route("/")
def home():

        return render_template(
            "index.html",
            app_name=current_app.config["APP_NAME"],
            version=current_app.config["APP_VERSION"]
        )
@main_bp.route("/encrypt",methods=['GET','POST'])
def encrypt():

        return render_template(
            "encrypt.html",
            app_name=current_app.config["APP_NAME"],
            version=current_app.config["APP_VERSION"]
        )
@main_bp.route("/decrypt",methods=['GET','POST'])
def decrypt():
    
        return render_template(
              "decrypt.html",
              app_name=current_app.config["APP_NAME"],
              version=current_app.config["APP_VERSION"]
            )
@main_bp.route("/history",methods=['GET','POST'])
def history():
        
            return render_template(
              "history.html",
              app_name=current_app.config["APP_NAME"],
              version=current_app.config["APP_VERSION"]
            )

@main_bp.route("/health")
def health():

        return jsonify({
            "status": "running",
            "version": current_app.config["APP_VERSION"]
        })
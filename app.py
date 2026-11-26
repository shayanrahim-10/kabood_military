# -*- coding: utf-8 -*-
"""
سامانه اتوماسیون نظامی کبود (Kabood Military Automation System)
نسخه کامل با احراز هویت، مدیریت نیرو، پیام‌رسانی، گشت و عملیات، پرتال اطلاعاتی
"""

import os
import uuid
from datetime import datetime, timedelta
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from flask import (
    Flask, render_template, request, redirect, url_for, flash,
    session, jsonify, send_from_directory, abort
)
from flask_sqlalchemy import SQLAlchemy
from flask_login import (
    LoginManager, UserMixin, login_user, logout_user,
    login_required, current_user
)

# ==================== تنظیمات ====================
app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'kabood-military-secret-key-2024-secure-xai')
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(app.instance_path, 'military.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = os.path.join(os.path.dirname(__file__), 'static', 'uploads')
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=8)

os.makedirs(app.instance_path, exist_ok=True)
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message = 'لطفاً وارد شوید.'
login_manager.login_message_category = 'warning'

ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'webp', 'mp3', 'wav', 'ogg', 'm4a', 'webm'}

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

# ==================== مدل‌ها ====================
class User(UserMixin, db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    password_plain = db.Column(db.String(128))  # فقط برای نمایش در پنل فرماندهی
    role = db.Column(db.String(20), nullable=False)  # commander, personnel, intelligence
    # اطلاعات شخصی نیرو
    first_name = db.Column(db.String(50))
    last_name = db.Column(db.String(50))
    father_name = db.Column(db.String(50))
    age = db.Column(db.Integer)
    rank = db.Column(db.String(50))  # درجه
    responsibility = db.Column(db.String(100))  # مسئولیت
    experience = db.Column(db.String(200))  # سابقه
    salary = db.Column(db.String(50))  # واریز حقوق
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_login = db.Column(db.DateTime)

    # روابط
    sent_messages = db.relationship('Message', foreign_keys='Message.sender_id', backref='sender', lazy='dynamic')
    received_messages = db.relationship('MessageRecipient', backref='recipient', lazy='dynamic')
    operations = db.relationship('Operation', backref='personnel', lazy='dynamic')
    inquiries = db.relationship('InquiryLog', backref='user', lazy='dynamic')

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)
        self.password_plain = password  # برای نمایش در پنل فرمانده

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    @property
    def full_name(self):
        if self.first_name or self.last_name:
            return f"{self.first_name or ''} {self.last_name or ''}".strip()
        return self.username

    def to_dict(self):
        return {
            'id': self.id,
            'username': self.username,
            'role': self.role,
            'first_name': self.first_name,
            'last_name': self.last_name,
            'father_name': self.father_name,
            'age': self.age,
            'rank': self.rank,
            'responsibility': self.responsibility,
            'experience': self.experience,
            'salary': self.salary,
            'is_active': self.is_active,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'password_plain': self.password_plain if current_user.is_authenticated and current_user.role == 'commander' else None
        }


class Message(db.Model):
    __tablename__ = 'messages'
    id = db.Column(db.Integer, primary_key=True)
    sender_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    subject = db.Column(db.String(200))
    body = db.Column(db.Text, nullable=False)
    attachment = db.Column(db.String(255))  # مسیر فایل
    attachment_type = db.Column(db.String(20))  # image / audio
    is_emergency = db.Column(db.Boolean, default=False)
    parent_id = db.Column(db.Integer, db.ForeignKey('messages.id'))  # برای پاسخ
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)

    recipients = db.relationship('MessageRecipient', backref='message', lazy='dynamic', cascade='all, delete-orphan')
    replies = db.relationship('Message', backref=db.backref('parent', remote_side=[id]), lazy='dynamic')


class MessageRecipient(db.Model):
    __tablename__ = 'message_recipients'
    id = db.Column(db.Integer, primary_key=True)
    message_id = db.Column(db.Integer, db.ForeignKey('messages.id'), nullable=False)
    recipient_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    is_read = db.Column(db.Boolean, default=False)
    read_at = db.Column(db.DateTime)


class Operation(db.Model):
    __tablename__ = 'operations'
    id = db.Column(db.Integer, primary_key=True)
    personnel_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    op_type = db.Column(db.String(50), nullable=False)  # گشت / عملیات / کشف
    title = db.Column(db.String(150), nullable=False)
    description = db.Column(db.Text)
    discoveries = db.Column(db.Text)  # کشفیات
    location = db.Column(db.String(100))
    start_time = db.Column(db.DateTime)
    end_time = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class InquiryLog(db.Model):
    __tablename__ = 'inquiry_logs'
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    system_name = db.Column(db.String(50))  # کاتب / عاشورا / امام رضا / مقداد
    query_text = db.Column(db.String(300))
    result_summary = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class Notification(db.Model):
    __tablename__ = 'notifications'
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    title = db.Column(db.String(150))
    body = db.Column(db.String(500))
    link = db.Column(db.String(200))
    is_read = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class EmergencyBroadcast(db.Model):
    __tablename__ = 'emergency_broadcasts'
    id = db.Column(db.Integer, primary_key=True)
    sender_id = db.Column(db.Integer, db.ForeignKey('users.id'))
    message = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    is_active = db.Column(db.Boolean, default=True)


# ==================== لاگین منیجر ====================
@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


# ==================== دکوراتورها ====================
def role_required(*roles):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if not current_user.is_authenticated or current_user.role not in roles:
                flash('دسترسی غیرمجاز.', 'danger')
                return redirect(url_for('login'))
            return f(*args, **kwargs)
        return decorated_function
    return decorator


# ==================== راه‌اندازی اولیه ====================
def init_db():
    with app.app_context():
        db.create_all()
        # ایجاد حساب فرمانده
        if not User.query.filter_by(username='kabood@fava12345').first():
            cmd = User(
                username='kabood@fava12345',
                role='commander',
                first_name='فرمانده',
                last_name='کبود',
                rank='سرهنگ',
                responsibility='فرماندهی کل'
            )
            cmd.set_password('kabood@fava12345')
            db.session.add(cmd)

        # ایجاد حساب اطلاعاتی
        if not User.query.filter_by(username='114kabood114').first():
            intel = User(
                username='114kabood114',
                role='intelligence',
                first_name='نیروی',
                last_name='اطلاعاتی',
                rank='ستوان',
                responsibility='اطلاعات و شناسایی'
            )
            intel.set_password('114kabood114')
            db.session.add(intel)

        db.session.commit()
        print("✅ پایگاه داده و حساب‌های اولیه ایجاد شد.")


# ==================== روت‌های اصلی ====================
@app.route('/')
def index():
    if current_user.is_authenticated:
        if current_user.role == 'commander':
            return redirect(url_for('commander_dashboard'))
        elif current_user.role == 'personnel':
            return redirect(url_for('personnel_dashboard'))
        elif current_user.role == 'intelligence':
            return redirect(url_for('intelligence_portal'))
    return redirect(url_for('login'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('index'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        login_type = request.form.get('login_type', 'personnel')  # commander / personnel / intelligence

        user = User.query.filter_by(username=username, is_active=True).first()
        if user and user.check_password(password):
            # بررسی نوع ورود
            if login_type == 'commander' and user.role != 'commander':
                flash('این حساب متعلق به فرماندهی نیست.', 'danger')
                return render_template('login.html')
            if login_type == 'personnel' and user.role != 'personnel':
                flash('این حساب متعلق به نیرو نیست.', 'danger')
                return render_template('login.html')
            if login_type == 'intelligence' and user.role != 'intelligence':
                flash('این حساب متعلق به نیروهای اطلاعاتی نیست.', 'danger')
                return render_template('login.html')

            login_user(user, remember=True)
            user.last_login = datetime.utcnow()
            db.session.commit()
            flash(f'خوش آمدید {user.full_name}', 'success')
            return redirect(url_for('index'))
        else:
            flash('نام کاربری یا رمز عبور اشتباه است.', 'danger')

    return render_template('login.html')


@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('با موفقیت خارج شدید.', 'info')
    return redirect(url_for('login'))


# ==================== داشبورد فرماندهی ====================
@app.route('/commander')
@login_required
@role_required('commander')
def commander_dashboard():
    personnel_count = User.query.filter_by(role='personnel', is_active=True).count()
    unread_msgs = MessageRecipient.query.join(Message).filter(
        MessageRecipient.recipient_id == current_user.id,
        MessageRecipient.is_read == False
    ).count()
    recent_ops = Operation.query.order_by(Operation.created_at.desc()).limit(10).all()
    recent_inquiries = InquiryLog.query.order_by(InquiryLog.created_at.desc()).limit(10).all()
    active_emergency = EmergencyBroadcast.query.filter_by(is_active=True).order_by(EmergencyBroadcast.created_at.desc()).first()
    return render_template('commander_dashboard.html',
                           personnel_count=personnel_count,
                           unread_msgs=unread_msgs,
                           recent_ops=recent_ops,
                           recent_inquiries=recent_inquiries,
                           active_emergency=active_emergency)


@app.route('/commander/personnel')
@login_required
@role_required('commander')
def manage_personnel():
    personnel = User.query.filter_by(role='personnel').order_by(User.created_at.desc()).all()
    return render_template('manage_personnel.html', personnel=personnel)


@app.route('/commander/personnel/add', methods=['GET', 'POST'])
@login_required
@role_required('commander')
def add_personnel():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()
        if not username or not password:
            flash('نام کاربری و رمز عبور الزامی است.', 'danger')
            return redirect(url_for('add_personnel'))

        if User.query.filter_by(username=username).first():
            flash('این نام کاربری قبلاً ثبت شده است.', 'danger')
            return redirect(url_for('add_personnel'))

        user = User(
            username=username,
            role='personnel',
            first_name=request.form.get('first_name', '').strip(),
            last_name=request.form.get('last_name', '').strip(),
            father_name=request.form.get('father_name', '').strip(),
            age=request.form.get('age') or None,
            rank=request.form.get('rank', '').strip(),
            responsibility=request.form.get('responsibility', '').strip(),
            experience=request.form.get('experience', '').strip(),
            salary=request.form.get('salary', '').strip()
        )
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        flash(f'نیرو {user.full_name} با موفقیت اضافه شد.', 'success')
        return redirect(url_for('manage_personnel'))

    return render_template('add_personnel.html')


@app.route('/commander/personnel/<int:user_id>/edit', methods=['GET', 'POST'])
@login_required
@role_required('commander')
def edit_personnel(user_id):
    user = User.query.filter_by(id=user_id, role='personnel').first_or_404()
    if request.method == 'POST':
        user.first_name = request.form.get('first_name', '').strip()
        user.last_name = request.form.get('last_name', '').strip()
        user.father_name = request.form.get('father_name', '').strip()
        user.age = request.form.get('age') or None
        user.rank = request.form.get('rank', '').strip()
        user.responsibility = request.form.get('responsibility', '').strip()
        user.experience = request.form.get('experience', '').strip()
        user.salary = request.form.get('salary', '').strip()
        user.is_active = request.form.get('is_active') == 'on'

        new_password = request.form.get('password', '').strip()
        if new_password:
            user.set_password(new_password)

        db.session.commit()
        flash('اطلاعات نیرو به‌روزرسانی شد.', 'success')
        return redirect(url_for('manage_personnel'))

    return render_template('edit_personnel.html', user=user)


@app.route('/commander/personnel/<int:user_id>/delete', methods=['POST'])
@login_required
@role_required('commander')
def delete_personnel(user_id):
    user = User.query.filter_by(id=user_id, role='personnel').first_or_404()
    user.is_active = False
    db.session.commit()
    flash('نیرو غیرفعال شد.', 'info')
    return redirect(url_for('manage_personnel'))


@app.route('/commander/personnel/<int:user_id>/ops')
@login_required
@role_required('commander')
def view_personnel_ops(user_id):
    user = User.query.filter_by(id=user_id, role='personnel').first_or_404()
    ops = Operation.query.filter_by(personnel_id=user_id).order_by(Operation.created_at.desc()).all()
    return render_template('personnel_ops.html', user=user, ops=ops)


# ==================== پیام‌رسانی ====================
@app.route('/messages')
@login_required
def messages():
    # پیام‌های دریافتی
    received = MessageRecipient.query.filter_by(recipient_id=current_user.id)\
        .join(Message).order_by(Message.created_at.desc()).all()
    # پیام‌های ارسالی
    sent = Message.query.filter_by(sender_id=current_user.id).order_by(Message.created_at.desc()).all()
    return render_template('messages.html', received=received, sent=sent)


@app.route('/messages/compose', methods=['GET', 'POST'])
@login_required
def compose_message():
    if request.method == 'POST':
        subject = request.form.get('subject', '').strip()
        body = request.form.get('body', '').strip()
        recipient_ids = request.form.getlist('recipients')
        is_emergency = request.form.get('is_emergency') == 'on'
        parent_id = request.form.get('parent_id') or None

        if not body:
            flash('متن پیام الزامی است.', 'danger')
            return redirect(url_for('compose_message'))

        if not recipient_ids and not is_emergency:
            flash('حداقل یک گیرنده انتخاب کنید.', 'danger')
            return redirect(url_for('compose_message'))

        # آپلود فایل
        attachment = None
        attachment_type = None
        if 'attachment' in request.files:
            file = request.files['attachment']
            if file and file.filename and allowed_file(file.filename):
                ext = file.filename.rsplit('.', 1)[1].lower()
                filename = f"{uuid.uuid4().hex}.{ext}"
                filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
                file.save(filepath)
                attachment = filename
                if ext in {'png', 'jpg', 'jpeg', 'gif', 'webp'}:
                    attachment_type = 'image'
                else:
                    attachment_type = 'audio'

        msg = Message(
            sender_id=current_user.id,
            subject=subject or ('پیام اضطراری' if is_emergency else 'بدون موضوع'),
            body=body,
            attachment=attachment,
            attachment_type=attachment_type,
            is_emergency=is_emergency,
            parent_id=int(parent_id) if parent_id else None
        )
        db.session.add(msg)
        db.session.flush()

        # گیرندگان
        if is_emergency:
            # به همه نیروها و اطلاعاتی
            targets = User.query.filter(User.role.in_(['personnel', 'intelligence']), User.is_active == True).all()
            for t in targets:
                if t.id != current_user.id:
                    db.session.add(MessageRecipient(message_id=msg.id, recipient_id=t.id))
                    # نوتیفیکیشن
                    db.session.add(Notification(
                        user_id=t.id,
                        title='🚨 پیام اضطراری',
                        body=body[:100],
                        link=url_for('view_message', msg_id=msg.id)
                    ))
        else:
            for rid in recipient_ids:
                rid = int(rid)
                if rid != current_user.id:
                    db.session.add(MessageRecipient(message_id=msg.id, recipient_id=rid))
                    db.session.add(Notification(
                        user_id=rid,
                        title=f'پیام جدید از {current_user.full_name}',
                        body=body[:100],
                        link=url_for('view_message', msg_id=msg.id)
                    ))

        db.session.commit()
        flash('پیام با موفقیت ارسال شد.', 'success')
        return redirect(url_for('messages'))

    # لیست گیرندگان ممکن
    if current_user.role == 'commander':
        recipients = User.query.filter(User.role.in_(['personnel', 'intelligence']), User.is_active == True).all()
    else:
        # نیرو می‌تواند به فرمانده و سایر نیروها پیام دهد
        recipients = User.query.filter(
            User.id != current_user.id,
            User.is_active == True,
            User.role.in_(['commander', 'personnel', 'intelligence'])
        ).all()

    parent_id = request.args.get('reply_to')
    parent_msg = None
    if parent_id:
        parent_msg = Message.query.get(parent_id)

    return render_template('compose_message.html', recipients=recipients, parent_msg=parent_msg)


@app.route('/messages/<int:msg_id>')
@login_required
def view_message(msg_id):
    msg = Message.query.get_or_404(msg_id)
    # بررسی دسترسی
    is_recipient = MessageRecipient.query.filter_by(message_id=msg_id, recipient_id=current_user.id).first()
    is_sender = msg.sender_id == current_user.id
    if not (is_recipient or is_sender or current_user.role == 'commander'):
        abort(403)

    # علامت‌گذاری خوانده‌شده
    if is_recipient and not is_recipient.is_read:
        is_recipient.is_read = True
        is_recipient.read_at = datetime.utcnow()
        db.session.commit()

    replies = Message.query.filter_by(parent_id=msg_id).order_by(Message.created_at).all()
    return render_template('view_message.html', msg=msg, replies=replies, is_recipient=is_recipient)


@app.route('/messages/<int:msg_id>/reply', methods=['POST'])
@login_required
def reply_message(msg_id):
    parent = Message.query.get_or_404(msg_id)
    body = request.form.get('body', '').strip()
    if not body:
        flash('متن پاسخ خالی است.', 'danger')
        return redirect(url_for('view_message', msg_id=msg_id))

    # گیرنده = فرستنده پیام اصلی + سایر گیرندگان اصلی
    reply = Message(
        sender_id=current_user.id,
        subject=f"پاسخ: {parent.subject}",
        body=body,
        parent_id=msg_id
    )
    db.session.add(reply)
    db.session.flush()

    # ارسال به فرستنده اصلی و سایرین
    targets = set()
    targets.add(parent.sender_id)
    for r in parent.recipients:
        targets.add(r.recipient_id)
    targets.discard(current_user.id)

    for tid in targets:
        db.session.add(MessageRecipient(message_id=reply.id, recipient_id=tid))
        db.session.add(Notification(
            user_id=tid,
            title=f'پاسخ از {current_user.full_name}',
            body=body[:100],
            link=url_for('view_message', msg_id=reply.id)
        ))

    db.session.commit()
    flash('پاسخ ارسال شد.', 'success')
    return redirect(url_for('view_message', msg_id=msg_id))


# ==================== اعلان اضطراری ====================
@app.route('/commander/emergency', methods=['GET', 'POST'])
@login_required
@role_required('commander')
def emergency():
    if request.method == 'POST':
        message = request.form.get('message', '').strip()
        if not message:
            flash('متن اعلان الزامی است.', 'danger')
            return redirect(url_for('emergency'))

        # غیرفعال کردن اعلان‌های قبلی
        EmergencyBroadcast.query.filter_by(is_active=True).update({'is_active': False})

        bc = EmergencyBroadcast(sender_id=current_user.id, message=message)
        db.session.add(bc)

        # پیام به همه
        msg = Message(
            sender_id=current_user.id,
            subject='🚨 اعلان وضعیت اضطراری',
            body=message,
            is_emergency=True
        )
        db.session.add(msg)
        db.session.flush()

        targets = User.query.filter(User.role.in_(['personnel', 'intelligence']), User.is_active == True).all()
        for t in targets:
            db.session.add(MessageRecipient(message_id=msg.id, recipient_id=t.id))
            db.session.add(Notification(
                user_id=t.id,
                title='🚨 وضعیت اضطراری - فوراً سامانه را چک کنید',
                body=message[:150],
                link=url_for('view_message', msg_id=msg.id)
            ))

        db.session.commit()
        flash('اعلان اضطراری به همه نیروها ارسال شد.', 'success')
        return redirect(url_for('commander_dashboard'))

    history = EmergencyBroadcast.query.order_by(EmergencyBroadcast.created_at.desc()).limit(20).all()
    return render_template('emergency.html', history=history)


# ==================== داشبورد نیرو ====================
@app.route('/personnel')
@login_required
@role_required('personnel')
def personnel_dashboard():
    unread = MessageRecipient.query.filter_by(recipient_id=current_user.id, is_read=False).count()
    my_ops = Operation.query.filter_by(personnel_id=current_user.id).order_by(Operation.created_at.desc()).limit(5).all()
    notifications = Notification.query.filter_by(user_id=current_user.id, is_read=False)\
        .order_by(Notification.created_at.desc()).limit(10).all()
    active_emergency = EmergencyBroadcast.query.filter_by(is_active=True).first()
    return render_template('personnel_dashboard.html',
                           unread=unread,
                           my_ops=my_ops,
                           notifications=notifications,
                           active_emergency=active_emergency)


@app.route('/personnel/operations', methods=['GET', 'POST'])
@login_required
@role_required('personnel')
def my_operations():
    if request.method == 'POST':
        op = Operation(
            personnel_id=current_user.id,
            op_type=request.form.get('op_type', 'گشت'),
            title=request.form.get('title', '').strip(),
            description=request.form.get('description', '').strip(),
            discoveries=request.form.get('discoveries', '').strip(),
            location=request.form.get('location', '').strip(),
            start_time=datetime.strptime(request.form.get('start_time'), '%Y-%m-%dT%H:%M') if request.form.get('start_time') else None,
            end_time=datetime.strptime(request.form.get('end_time'), '%Y-%m-%dT%H:%M') if request.form.get('end_time') else None
        )
        if not op.title:
            flash('عنوان الزامی است.', 'danger')
            return redirect(url_for('my_operations'))
        db.session.add(op)
        db.session.commit()
        flash('گشت/عملیات ثبت شد.', 'success')
        return redirect(url_for('my_operations'))

    ops = Operation.query.filter_by(personnel_id=current_user.id).order_by(Operation.created_at.desc()).all()
    return render_template('my_operations.html', ops=ops)


# ==================== پرتال اطلاعاتی ====================
@app.route('/intelligence')
@login_required
@role_required('intelligence')
def intelligence_portal():
    recent_logs = InquiryLog.query.filter_by(user_id=current_user.id).order_by(InquiryLog.created_at.desc()).limit(10).all()
    return render_template('intelligence_portal.html', recent_logs=recent_logs)


@app.route('/intelligence/<system_name>', methods=['GET', 'POST'])
@login_required
@role_required('intelligence')
def intelligence_system(system_name):
    systems = {
        'kateb': {'title': 'سامانه کاتب', 'desc': 'سامانه ثبت و مدیریت اسناد و گزارش‌ها'},
        'ashura': {'title': 'سامانه عاشورا', 'desc': 'سامانه استعلام و شناسایی افراد و خودروها'},
        'imamreza': {'title': 'سامانه امام رضا', 'desc': 'ثبت نیروهای اطلاعاتی و عوامل'},
        'meghdad': {'title': 'سامانه مقداد', 'desc': 'شناسایی از روی چهره و بیومتریک'}
    }
    if system_name not in systems:
        abort(404)

    if request.method == 'POST':
        query = request.form.get('query', '').strip()
        result = request.form.get('result', '').strip() or 'استعلام انجام شد - نتیجه ثبت گردید.'
        log = InquiryLog(
            user_id=current_user.id,
            system_name=systems[system_name]['title'],
            query_text=query,
            result_summary=result
        )
        db.session.add(log)
        db.session.commit()
        flash('استعلام/ثبت با موفقیت انجام و در سابقه ذخیره شد.', 'success')
        return redirect(url_for('intelligence_system', system_name=system_name))

    logs = InquiryLog.query.filter_by(user_id=current_user.id, system_name=systems[system_name]['title'])\
        .order_by(InquiryLog.created_at.desc()).limit(20).all()
    return render_template('intelligence_system.html', system=systems[system_name], system_key=system_name, logs=logs)


# ==================== اعلان‌ها ====================
@app.route('/notifications')
@login_required
def notifications():
    notifs = Notification.query.filter_by(user_id=current_user.id).order_by(Notification.created_at.desc()).limit(50).all()
    # علامت همه خوانده‌شده
    Notification.query.filter_by(user_id=current_user.id, is_read=False).update({'is_read': True})
    db.session.commit()
    return render_template('notifications.html', notifs=notifs)


@app.route('/api/unread_count')
@login_required
def api_unread_count():
    count = MessageRecipient.query.filter_by(recipient_id=current_user.id, is_read=False).count()
    notif_count = Notification.query.filter_by(user_id=current_user.id, is_read=False).count()
    emergency = EmergencyBroadcast.query.filter_by(is_active=True).first()
    return jsonify({
        'messages': count,
        'notifications': notif_count,
        'emergency': emergency.message if emergency else None
    })


# ==================== آپلود فایل ====================
@app.route('/uploads/<filename>')
@login_required
def uploaded_file(filename):
    return send_from_directory(app.config['UPLOAD_FOLDER'], filename)


# ==================== اجرای برنامه ====================
if __name__ == '__main__':
    init_db()
    # برای دسترسی از دستگاه‌های دیگر در شبکه محلی
    app.run(host='0.0.0.0', port=5000, debug=True)

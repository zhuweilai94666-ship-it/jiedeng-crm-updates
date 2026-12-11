#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
捷登国内中心 · 客户CRM系统 · 内测版
零依赖：Python 3 标准库 + SQLite
局域网版：Windows 双击 启动CRM.bat，同事访问 http://主机局域网IP:8765
在线版：部署到云服务器后运行 python3 server.py --host 0.0.0.0 --port 8765
"""
import argparse, base64, csv, hashlib, hmac, io, json, os, re, secrets, shutil, socket, sqlite3, subprocess, sys, threading, time, urllib.request, zipfile
from datetime import date, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB = os.path.join(BASE_DIR, "data", "crm.db")
SESSIONS = {}  # token -> (user_id, expiry)
SESSION_TTL = 12 * 3600
LOGIN_FAILS = {}  # (ip, username) -> [failure timestamps]
LOGIN_LOCK = threading.Lock()
LOGIN_MAX_FAILS = 5
LOGIN_WINDOW = 600      # 10 分钟内失败 5 次则锁定
LOGIN_LOCKOUT = 600     # 锁定 10 分钟
DEFAULT_ADMIN_PASSWORD = "admin123"
VERSION = "4.2"
LAUNCH_ARGS = []  # 启动参数，自动升级重启时复用

SEGMENTS = ["疗休养", "企退", "春秋游活动", "党员活动", "其他旅游业务"]
NATURES = ["独立招标", "入围标", "直接委托", "框架协议", "询价比选", "单一来源", "其他"]
ORG_TYPES = ["机关", "事业单位", "国企", "工会", "协会", "学校", "医院", "企业", "其他"]
COOP_STATUS = ["合作中", "潜在客户", "已暂停", "已流失"]
STAGES = ["初步接触", "已出方案", "洽谈/投标", "已成交", "已结束", "已流失"]
ROLES = ["管理员", "主管", "销售", "操作员", "普通用户"]  # 操作员=计调，普通用户=普通访问；一个账号可叠加多个角色

# field: (key, 中文表头)
FIELDS = {
    "customers": [("name","单位名称"),("parent_org","所属集团/上级单位"),("overview","单位简况"),
        ("org_type","单位性质"),("region","所在地区"),("main_leader","主要负责人"),
        ("supervisor_leader","分管负责人"),("contact_name","具体业务联络人"),("contact_title","联络人职务"),
        ("contact_phone","联络人电话"),("contact_email","联络人邮箱"),("contact_wechat","联络人微信"),
        ("cooperation_status","合作状态"),("business_nature","业务性质"),("notes","备注"),
        ("sales_username","负责销售账号"),("operator_username","负责操作员账号")],
    "opportunities": [("customer_name","单位名称"),("title","商机名称"),("business_segment","业务板块"),
        ("business_nature","业务性质"),("stage","阶段"),("amount","金额(元)"),("people","预计出行人数"),
        ("destination","目的地/线路"),("travel_date","预计出行日期"),("owner","负责人"),("notes","备注")],
    "process_records": [("customer_name","单位名称"),("record_type","记录类型"),("record_date","记录日期"),
        ("contact_person","客户对接人"),("our_person","我方人员"),("method","沟通方式"),
        ("content","记录内容"),("next_action","下一步")],
    "todos": [("customer_name","单位名称"),("title","任务"),("todo_type","类型"),("owner","负责人"),
        ("due_date","到期日"),("status","状态"),("notes","备注")],
    "procurement": [("customer_name","单位名称"),("title","采购事项"),("business_segment","业务板块"),
        ("business_nature","业务性质"),("start_date","启动日"),("end_date","结束日"),
        ("status","状态"),("owner","负责人"),("notes","备注")],
}
TABLES = {"customers":"customers","opportunities":"opportunities","process_records":"process_records",
          "todos":"todos","procurement":"procurement_windows","users":"users"}
TEMPLATES = {
    "customers": "示例单位,示例集团,单位简况示例,事业单位,上海,张主任,李副主任,王老师,工会干事,13800000000,example@example.com,wx_example,合作中,入围标,备注示例,sales01,operator01",
    "opportunities": "示例单位,2026年疗休养项目,疗休养,入围标,已出方案,360000,120,千岛湖,2026-05-01,销售姓名,备注示例",
    "process_records": "示例单位,销售记录,2026-01-01,王老师,销售姓名,微信,沟通疗休养方案,下周发报价",
    "todos": "示例单位,跟进疗休养报价,跟进,销售姓名,2026-01-10,待办,备注示例",
    "procurement": "示例单位,疗休养采购,疗休养,入围标,2026-01-01,2026-01-31,进行中,销售姓名,备注示例",
}

def hash_password(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200_000)
    return f"pbkdf2${salt}${dk.hex()}"

def check_password(pw, stored):
    try:
        _, salt, _ = stored.split("$", 2)
        return hmac.compare_digest(hash_password(pw, salt), stored)
    except Exception:
        return False

def validate_password(pw, username=""):
    pw = pw or ""
    if len(pw) < 8: raise ValueError("密码至少8位")
    if pw == DEFAULT_ADMIN_PASSWORD: raise ValueError("不能使用默认密码，请换一个新密码")
    if username and pw.lower() == username.lower(): raise ValueError("密码不能与账号相同")
    return pw

class DB:
    def __init__(self, path):
        self.path = path
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.init()
    def conn(self):
        c = sqlite3.connect(self.path); c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON"); return c
    def init(self):
        with self.conn() as c:
            c.executescript("""
            CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
              password_hash TEXT NOT NULL, display_name TEXT, role TEXT DEFAULT '普通用户',
              enabled INTEGER DEFAULT 1, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE IF NOT EXISTS customers(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
              parent_org TEXT, overview TEXT, org_type TEXT, region TEXT, main_leader TEXT,
              supervisor_leader TEXT, contact_name TEXT, contact_title TEXT, contact_phone TEXT,
              contact_email TEXT, contact_wechat TEXT, cooperation_status TEXT DEFAULT '合作中',
              business_nature TEXT, notes TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
              updated_at TEXT DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE IF NOT EXISTS opportunities(id INTEGER PRIMARY KEY AUTOINCREMENT,
              customer_id INTEGER REFERENCES customers(id) ON DELETE SET NULL, title TEXT,
              business_segment TEXT, business_nature TEXT, stage TEXT DEFAULT '初步接触',
              amount REAL DEFAULT 0, people INTEGER DEFAULT 0, destination TEXT, travel_date TEXT,
              owner TEXT, notes TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE IF NOT EXISTS process_records(id INTEGER PRIMARY KEY AUTOINCREMENT,
              customer_id INTEGER REFERENCES customers(id) ON DELETE SET NULL, record_type TEXT,
              record_date TEXT, contact_person TEXT, our_person TEXT, method TEXT, content TEXT,
              next_action TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE IF NOT EXISTS todos(id INTEGER PRIMARY KEY AUTOINCREMENT,
              customer_id INTEGER REFERENCES customers(id) ON DELETE SET NULL, title TEXT NOT NULL,
              todo_type TEXT, owner TEXT, due_date TEXT, status TEXT DEFAULT '待办', notes TEXT,
              created_at TEXT DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE IF NOT EXISTS procurement_windows(id INTEGER PRIMARY KEY AUTOINCREMENT,
              customer_id INTEGER REFERENCES customers(id) ON DELETE SET NULL, title TEXT,
              business_segment TEXT, business_nature TEXT, start_date TEXT, end_date TEXT,
              status TEXT DEFAULT '未启动', owner TEXT, notes TEXT,
              created_at TEXT DEFAULT CURRENT_TIMESTAMP);
            """)
            # v3 权限：客户指派负责销售/操作员；各业务表记录创建人
            def add_col(table, col, ddl):
                cols_t = [r[1] for r in c.execute(f"PRAGMA table_info({table})").fetchall()]
                if col not in cols_t:
                    c.execute(f"ALTER TABLE {table} ADD COLUMN {ddl}")
            add_col("users", "roles", "roles TEXT")
            c.execute("UPDATE users SET roles=role WHERE roles IS NULL OR roles=''")
            add_col("customers", "sales_user_id", "sales_user_id INTEGER")
            add_col("customers", "operator_user_id", "operator_user_id INTEGER")
            add_col("customers", "created_by", "created_by INTEGER")
            for _t in ("opportunities", "process_records", "todos", "procurement_windows"):
                add_col(_t, "created_by", "created_by INTEGER")
            cols = [r[1] for r in c.execute("PRAGMA table_info(users)").fetchall()]
            if "must_change_password" not in cols:
                c.execute("ALTER TABLE users ADD COLUMN must_change_password INTEGER DEFAULT 0")
            row = c.execute("SELECT id,password_hash FROM users WHERE username='admin'").fetchone()
            if not row:
                c.execute("INSERT INTO users(username,password_hash,display_name,role,enabled,must_change_password) VALUES(?,?,?,?,1,1)",
                          ("admin", hash_password(DEFAULT_ADMIN_PASSWORD), "系统管理员", "管理员"))
                print("[提示] 已创建默认管理员 admin，首次登录必须修改默认密码后才能使用。")
            elif check_password(DEFAULT_ADMIN_PASSWORD, row["password_hash"]):
                # 旧数据库若仍是默认密码，升级后强制修改
                c.execute("UPDATE users SET must_change_password=1 WHERE id=?", (row["id"],))

DBOBJ = None

def rows_to_dicts(rows): return [dict(r) for r in rows]

# ---------- v3 角色权限 ----------
# 管理员：全部数据 + 用户管理 + 删除客户
# 销售：查看/编辑全部客户及相关业务，可新增客户、批量导入导出，不能删除客户、不能管用户
# 操作员：只能查看/编辑指派给自己的客户（operator_user_id=本人）及这些客户的商机/记录/待办/采购窗口；
#         不能新增/删除客户、不能批量导入，导出只导出自己范围
# 普通用户：只读，且只能看指派给自己的客户（operator_user_id 或 sales_user_id=本人）及相关业务
def user_roles(u):
    if not u: return []
    roles = u.get("roles")
    if isinstance(roles, str):
        roles = [r.strip() for r in roles.split(",") if r.strip()]
    if not roles and u.get("role"):
        roles = [u["role"]]
    return [r for r in roles if r in ROLES]
def has_role(u, *names): return any(r in user_roles(u) for r in names)
def is_admin(u): return has_role(u, "管理员")
def is_supervisor(u): return has_role(u, "主管")
def can_manage_users(u): return has_role(u, "管理员", "主管")
def sees_all(u): return has_role(u, "管理员", "主管", "销售")
def can_write(u): return has_role(u, "管理员", "主管", "销售", "操作员")

def customer_scope_sql(u, alias="cu"):
    """返回 (where片段, 参数)。alias 为 customers 表别名。"""
    if sees_all(u):
        return "1=1", []
    if has_role(u, "操作员"):
        return f"{alias}.operator_user_id=?", [u["id"]]
    # 普通用户
    return f"({alias}.operator_user_id=? OR {alias}.sales_user_id=?)", [u["id"], u["id"]]

def can_access_customer(c, u, customer_id):
    if customer_id is None:
        return False
    if sees_all(u):
        return c.execute("SELECT 1 FROM customers WHERE id=?", (customer_id,)).fetchone() is not None
    where, params = customer_scope_sql(u, "cu")
    return c.execute(f"SELECT 1 FROM customers cu WHERE cu.id=? AND {where}",
                     [customer_id] + params).fetchone() is not None

def list_resource(res, u=None):
    table = TABLES[res]
    with DBOBJ.conn() as c:
        if res == "users":
            return rows_to_dicts(c.execute(
                "SELECT id,username,display_name,role,roles,enabled,created_at FROM users ORDER BY id").fetchall())
        if res == "customers":
            where, params = customer_scope_sql(u, "cu") if u else ("1=1", [])
            return rows_to_dicts(c.execute(
                "SELECT cu.*, su.username AS sales_username, su.display_name AS sales_name, "
                "ou.username AS operator_username, ou.display_name AS operator_name "
                "FROM customers cu LEFT JOIN users su ON su.id=cu.sales_user_id "
                "LEFT JOIN users ou ON ou.id=cu.operator_user_id "
                f"WHERE {where} ORDER BY cu.id DESC", params).fetchall())
        # others join customer name, scoped by customer visibility;
        # 无客户的待办：销售/管理员可见全部，操作员/普通用户只看自己创建的
        if u and not sees_all(u):
            where, params = customer_scope_sql(u, "cu")
            extra = f"(({where}) OR (t.customer_id IS NULL AND t.created_by=?))"
            params = params + [u["id"]]
            return rows_to_dicts(c.execute(
                f"SELECT t.*, COALESCE(cu.name,'') AS customer_name FROM {table} t "
                f"LEFT JOIN customers cu ON cu.id=t.customer_id WHERE {extra} ORDER BY t.id DESC",
                params).fetchall())
        return rows_to_dicts(c.execute(
            f"SELECT t.*, COALESCE(cu.name,'') AS customer_name FROM {table} t "
            f"LEFT JOIN customers cu ON cu.id=t.customer_id ORDER BY t.id DESC").fetchall())

def resolve_customer(c, data):
    cid = data.get("customer_id")
    if cid:
        try: return int(cid)
        except Exception: return None
    name = (data.get("customer_name") or "").strip()
    if name:
        r = c.execute("SELECT id FROM customers WHERE name=?", (name,)).fetchone()
        return r["id"] if r else None
    return None

def save_resource(res, data, rid=None, u=None):
    table = TABLES[res]
    with DBOBJ.conn() as c:
        if res == "users":
            # 角色可叠加：data["roles"] 为列表或逗号分隔字符串；兼容旧的单个 role
            raw_roles = data.get("roles")
            if isinstance(raw_roles, str):
                raw_roles = [r.strip() for r in raw_roles.split(",") if r.strip()]
            if not raw_roles and data.get("role"):
                raw_roles = [data["role"]]
            roles = [r for r in ROLES if r in (raw_roles or [])]
            if not roles:
                roles = ["普通用户"]
            vals = {"username": (data.get("username") or "").strip(),
                    "display_name": data.get("display_name") or "",
                    "role": roles[0], "roles": ",".join(roles),
                    "enabled": 1 if str(data.get("enabled", 1)) in ("1","true","True","启用") else 0}
            if not vals["username"]: raise ValueError("账号不能为空")
            if u is not None:
                if not can_manage_users(u):
                    raise PermissionError("只有管理员和主管可以管理用户")
                if not is_admin(u):
                    # 主管：不能创建/授予管理员，不能修改管理员账号
                    if "管理员" in roles:
                        raise PermissionError("主管不能创建或授予管理员权限")
                    if rid:
                        target = c.execute("SELECT role,roles FROM users WHERE id=?", (rid,)).fetchone()
                        if not target: raise ValueError("用户不存在")
                        t_roles = [r.strip() for r in (target["roles"] or target["role"] or "").split(",")]
                        if "管理员" in t_roles:
                            raise PermissionError("主管不能修改管理员账号")
                if rid and int(rid) == u["id"]:
                    if is_admin(u) and "管理员" not in roles:
                        raise ValueError("不能取消自己的管理员权限")
                    if not vals["enabled"]:
                        raise ValueError("不能停用自己的账号")
            if rid:
                sets = ",".join(f"{k}=?" for k in vals)
                params = list(vals.values())
                if data.get("password"):
                    validate_password(data["password"], vals["username"])
                    sets += ",password_hash=?,must_change_password=1"; params.append(hash_password(data["password"]))
                params.append(rid)
                c.execute(f"UPDATE users SET {sets} WHERE id=?", params)
            else:
                if not data.get("password"): raise ValueError("新用户必须设置密码")
                validate_password(data["password"], vals["username"])
                c.execute("INSERT INTO users(username,password_hash,display_name,role,roles,enabled,must_change_password) VALUES(?,?,?,?,?,?,1)",
                          (vals["username"], hash_password(data["password"]), vals["display_name"], vals["role"], vals["roles"], vals["enabled"]))
            return
        if u is not None and not can_write(u):
            raise PermissionError("普通用户为只读权限，不能新增或修改数据")
        fields = [k for k, _ in FIELDS[res] if k not in ("customer_name", "sales_username", "operator_username")]
        vals = {}
        for k in fields:
            v = data.get(k, "")
            if k in ("amount",):
                try: v = float(v or 0)
                except Exception: v = 0
            if k in ("people",):
                try: v = int(float(v or 0))
                except Exception: v = 0
            vals[k] = v
        if res != "customers":
            vals["customer_id"] = resolve_customer(c, data)
            fields = fields + ["customer_id"]
            if u is not None:
                if rid:
                    row = c.execute(f"SELECT customer_id, created_by FROM {table} WHERE id=?", (rid,)).fetchone()
                    if not row:
                        raise ValueError("记录不存在")
                    if not sees_all(u) and not (can_access_customer(c, u, row["customer_id"])
                                                or (row["customer_id"] is None and row["created_by"] == u["id"])):
                        raise PermissionError("无权修改其他客户的数据")
                # 新指定/改到的客户必须在本人可见范围内（无客户待办除外）
                if vals["customer_id"] is not None and not can_access_customer(c, u, vals["customer_id"]):
                    raise PermissionError("该单位不在你的权限范围内，不能为其新增或修改数据")
                if vals["customer_id"] is None and res != "todos" and (data.get("customer_name") or "").strip():
                    raise ValueError("找不到该单位，或该单位不在你的权限范围内")
        if res == "customers":
            if not str(vals.get("name") or "").strip():
                raise ValueError("单位名称不能为空")
            if u is not None:
                if rid:
                    if not can_access_customer(c, u, rid):
                        raise PermissionError("无权修改该客户")
                elif not sees_all(u):
                    raise PermissionError("只有管理员和销售可以新增机构客户，请联系销售或管理员指派")
            # 指派：只有管理员/销售可改；操作员编辑时保留原指派
            def user_id_by_username(name):
                name = (name or "").strip()
                if not name: return None
                r = c.execute("SELECT id FROM users WHERE username=?", (name,)).fetchone()
                if not r: raise ValueError(f"找不到账号 {name}，请先在用户管理中创建")
                return r["id"]
            if u is None or sees_all(u):
                sid = data.get("sales_user_id")
                oid = data.get("operator_user_id")
                vals["sales_user_id"] = int(sid) if str(sid or "").isdigit() else user_id_by_username(data.get("sales_username"))
                vals["operator_user_id"] = int(oid) if str(oid or "").isdigit() else user_id_by_username(data.get("operator_username"))
                if vals["sales_user_id"] is None and u is not None and has_role(u, "销售") and not rid:
                    vals["sales_user_id"] = u["id"]
                fields = fields + ["sales_user_id", "operator_user_id"]
        if not rid and u is not None:
            vals["created_by"] = u["id"]
            fields = fields + ["created_by"]
        if rid:
            sets = ",".join(f"{k}=?" for k in fields)
            c.execute(f"UPDATE {table} SET {sets} WHERE id=?", [vals[k] for k in fields] + [rid])
        else:
            cols = ",".join(fields); ph = ",".join("?" * len(fields))
            c.execute(f"INSERT INTO {table}({cols}) VALUES({ph})", [vals[k] for k in fields])

def overview(u=None):
    today = date.today(); week_end = today + timedelta(days=7)
    scoped = u is not None and not sees_all(u)
    cwhere, cparams = customer_scope_sql(u, "cu") if scoped else ("1=1", [])
    # 关联表范围：客户在可见范围内，或无客户且本人创建
    def rel(table_alias="t"):
        if not scoped:
            return "1=1", []
        return f"(({cwhere}) OR ({table_alias}.customer_id IS NULL AND {table_alias}.created_by=?))", cparams + [u["id"]]
    with DBOBJ.conn() as c:
        def one(sql, p=()):
            r = c.execute(sql, p).fetchone(); return r[0] if r and r[0] is not None else 0
        tw, tp = rel("t")
        stats = {
            "cooperating": one(f"SELECT COUNT(*) FROM customers cu WHERE cu.cooperation_status='合作中' AND {cwhere}", cparams),
            "customers_total": one(f"SELECT COUNT(*) FROM customers cu WHERE {cwhere}", cparams),
            "todos_pending": one(f"SELECT COUNT(*) FROM todos t LEFT JOIN customers cu ON cu.id=t.customer_id WHERE t.status!='已完成' AND {tw}", tp),
            "overdue": one(f"SELECT COUNT(*) FROM todos t LEFT JOIN customers cu ON cu.id=t.customer_id WHERE t.status!='已完成' AND t.due_date<? AND {tw}", [today.isoformat()] + tp),
            "due_week": one(f"SELECT COUNT(*) FROM todos t LEFT JOIN customers cu ON cu.id=t.customer_id WHERE t.status!='已完成' AND t.due_date>=? AND t.due_date<=? AND {tw}",
                            [today.isoformat(), week_end.isoformat()] + tp),
            "followups": one(f"SELECT COUNT(*) FROM process_records t LEFT JOIN customers cu ON cu.id=t.customer_id WHERE {tw}", tp),
        }
        recent = rows_to_dicts(c.execute(
            "SELECT t.*,COALESCE(cu.name,'') customer_name FROM todos t LEFT JOIN customers cu ON cu.id=t.customer_id "
            f"WHERE t.status!='已完成' AND {tw} ORDER BY t.due_date ASC LIMIT 20", tp).fetchall())
        month = today.strftime("%Y-%m")
        proc = rows_to_dicts(c.execute(
            "SELECT t.*,COALESCE(cu.name,'') customer_name FROM procurement_windows t "
            f"LEFT JOIN customers cu ON cu.id=t.customer_id WHERE substr(t.start_date,1,7)=? AND {tw} ORDER BY t.start_date",
            [month] + tp).fetchall())
        segments = []
        for sgm in SEGMENTS:
            r = c.execute(f"SELECT COUNT(*),COALESCE(SUM(t.amount),0),COALESCE(SUM(t.people),0) FROM opportunities t LEFT JOIN customers cu ON cu.id=t.customer_id WHERE t.business_segment=? AND {tw}", [sgm] + tp).fetchone()
            won = c.execute(f"SELECT COUNT(*),COALESCE(SUM(t.amount),0) FROM opportunities t LEFT JOIN customers cu ON cu.id=t.customer_id WHERE t.business_segment=? AND t.stage='已成交' AND {tw}", [sgm] + tp).fetchone()
            segments.append({"segment": sgm, "count": r[0], "amount": r[1], "people": r[2],
                             "won_count": won[0], "won_amount": won[1]})
        annual = []
        for y in range(today.year - 4, today.year + 1):
            r = c.execute(f"SELECT COUNT(*),COALESCE(SUM(t.amount),0),COALESCE(SUM(t.people),0) FROM opportunities t LEFT JOIN customers cu ON cu.id=t.customer_id "
                          f"WHERE substr(COALESCE(NULLIF(t.travel_date,''),t.created_at),1,4)=? AND {tw}", [str(y)] + tp).fetchone()
            annual.append({"year": y, "count": r[0], "amount": r[1], "people": r[2]})
    return {"stats": stats, "recent_todos": recent, "month_procurement": proc,
            "segments": segments, "annual": annual}

def export_csv(res, u=None):
    fields = FIELDS[res]; out = io.StringIO(); w = csv.writer(out)
    w.writerow([label for _, label in fields])
    for row in list_resource(res, u):
        w.writerow([row.get(k, "") for k, _ in fields])
    return out.getvalue()

def import_csv(res, text, u=None):
    if u is not None and not sees_all(u):
        raise PermissionError("只有管理员和销售可以批量导入数据")
    fields = FIELDS[res]
    label2key = {label: k for k, label in fields}; label2key.update({k: k for k, _ in fields})
    reader = csv.DictReader(io.StringIO(text.lstrip("\ufeff")))
    if not reader.fieldnames: raise ValueError("CSV 没有表头")
    ok = skip = 0; errors = []
    with DBOBJ.conn() as c:
        existing = {r[0] for r in c.execute("SELECT name FROM customers").fetchall()}
    for i, raw in enumerate(reader, start=2):
        data = {}
        for h, v in raw.items():
            if h is None: continue
            k = label2key.get(h.strip())
            if k: data[k] = (v or "").strip()
        if not any(data.values()): continue
        try:
            if res == "customers":
                if data.get("name") in existing: skip += 1; continue
                save_resource(res, data, u=u); existing.add(data.get("name")); ok += 1
            else:
                # 需要能匹配到单位（待办可无单位）
                if res != "todos" and data.get("customer_name"):
                    with DBOBJ.conn() as c:
                        if not resolve_customer(c, data): skip += 1; continue
                save_resource(res, data, u=u); ok += 1
        except Exception as e:
            skip += 1; errors.append(f"第{i}行: {e}")
    return {"imported": ok, "skipped": skip, "errors": errors[:10]}

# ---------- v4 自动升级 ----------
def _version_tuple(v):
    try: return tuple(int(x) for x in str(v).split("."))
    except Exception: return (0,)

def extract_new_server(payload_b64, filename="", raw=None):
    """从上传/下载的 zip 包或 server.py 文件中取出新版程序源码并校验。"""
    if raw is None:
        try:
            raw = base64.b64decode(payload_b64 or "", validate=True)
        except Exception:
            raise ValueError("上传内容损坏，请重新选择升级包")
    if len(raw) > 20 * 1024 * 1024:
        raise ValueError("升级包过大（超过20MB），请确认选对了文件")
    code = None
    if raw[:2] == b"PK":  # zip
        try:
            zf = zipfile.ZipFile(io.BytesIO(raw))
        except Exception:
            raise ValueError("这不是有效的 zip 升级包")
        names = [n for n in zf.namelist() if n.endswith("server.py") and "__MACOSX" not in n]
        if not names:
            raise ValueError("升级包里没有 server.py，请使用我提供的升级包")
        # 优先 jiedeng-crm/server.py
        names.sort(key=lambda n: (0 if n == "jiedeng-crm/server.py" else 1, len(n)))
        code = zf.read(names[0])
    elif (filename or "").endswith(".py"):
        code = raw
    else:
        raise ValueError("请选择升级包 zip 文件，或 server.py 文件")
    try:
        text = code.decode("utf-8")
    except Exception:
        raise ValueError("程序文件编码不正确，不是有效的升级包")
    if "捷登国内中心" not in text or "class Handler" not in text:
        raise ValueError("这不是捷登 CRM 的程序文件，已拒绝升级")
    try:
        compile(text, "server.py", "exec")
    except SyntaxError as e:
        raise ValueError(f"新版程序有语法错误，已拒绝升级：{e}")
    m = re.search(r'^VERSION\s*=\s*"([0-9.]+)"', text, re.M)
    new_version = m.group(1) if m else "未知"
    return text, new_version

def perform_upgrade(payload_b64, filename, u, raw=None):
    text, new_version = extract_new_server(payload_b64, filename, raw=raw)
    if new_version != "未知" and _version_tuple(new_version) < _version_tuple(VERSION):
        raise ValueError(f"升级包版本 {new_version} 比当前版本 {VERSION} 旧，已拒绝（如需回退请用回退功能）")
    stamp = time.strftime("%Y%m%d-%H%M%S")
    backup_dir = os.path.join(os.path.dirname(os.path.abspath(DBOBJ.path)), f"backup-{stamp}")
    os.makedirs(backup_dir, exist_ok=True)
    # 1) 备份数据库（用 SQLite 在线备份，服务运行中也可安全复制）
    src = sqlite3.connect(DBOBJ.path); dst = sqlite3.connect(os.path.join(backup_dir, "crm.db"))
    with dst: src.backup(dst)
    dst.close(); src.close()
    # 2) 备份当前程序
    server_path = os.path.abspath(__file__)
    shutil.copy2(server_path, os.path.join(backup_dir, f"server-v{VERSION}.py"))
    # 3) 原子替换程序文件（数据文件 data/crm.db 不动）
    tmp_path = server_path + ".new"
    with open(tmp_path, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp_path, server_path)
    with open(os.path.join(os.path.dirname(os.path.abspath(DBOBJ.path)), "upgrade.log"), "a", encoding="utf-8") as f:
        f.write(f"{stamp} {u.get('username')} 升级 v{VERSION} -> v{new_version}，备份在 {backup_dir}\n")
    return {"old_version": VERSION, "new_version": new_version,
            "backup": os.path.basename(backup_dir)}

def list_backups():
    data_dir = os.path.dirname(os.path.abspath(DBOBJ.path))
    out = []
    if os.path.isdir(data_dir):
        for name in sorted(os.listdir(data_dir), reverse=True):
            path = os.path.join(data_dir, name)
            if name.startswith("backup-") and os.path.isdir(path):
                progs = [f for f in os.listdir(path) if f.startswith("server-v") and f.endswith(".py")]
                out.append({"name": name, "program": progs[0] if progs else "",
                            "has_db": os.path.exists(os.path.join(path, "crm.db"))})
    return out[:10]

def perform_rollback(backup_name, u):
    if not re.fullmatch(r"backup-\d{8}-\d{6}", backup_name or ""):
        raise ValueError("备份名称不正确")
    backup_dir = os.path.join(os.path.dirname(os.path.abspath(DBOBJ.path)), backup_name)
    progs = [f for f in os.listdir(backup_dir) if f.startswith("server-v") and f.endswith(".py")] \
        if os.path.isdir(backup_dir) else []
    if not progs:
        raise ValueError("该备份里没有旧版程序，无法回退")
    with open(os.path.join(backup_dir, progs[0]), encoding="utf-8") as f:
        text = f.read()
    compile(text, "server.py", "exec")
    server_path = os.path.abspath(__file__)
    tmp_path = server_path + ".new"
    with open(tmp_path, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp_path, server_path)
    return {"rolled_back_to": progs[0]}

def schedule_restart(delay=1.0):
    """启动新进程接替当前服务，然后退出旧进程。同事刷新页面即可用新版。"""
    def _restart():
        time.sleep(delay)
        args = [sys.executable, os.path.abspath(__file__)] + LAUNCH_ARGS
        kwargs = {}
        if os.name == "nt":
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        subprocess.Popen(args, cwd=BASE_DIR, close_fds=True, **kwargs)
        time.sleep(0.5)
        os._exit(0)
    threading.Thread(target=_restart, daemon=True).start()

# ---------- v4.2 自动同步升级（系统主动拉取更新源，自动安装） ----------
# 更新源是一个固定地址的清单 JSON，例如：
# {"version":"4.3","url":"https://.../jiedeng-crm-v4.3.zip","sha256":"<zip的sha256>","notes":"更新说明"}
# 系统定时检查清单，发现新版后自动下载、校验 sha256、备份、安装、重启。客户数据不动。
def update_config_path():
    return os.path.join(os.path.dirname(os.path.abspath(DBOBJ.path)), "update_config.json")

def load_update_config():
    cfg = {"url": os.environ.get("CRM_UPDATE_URL", ""), "auto_install": True, "check_minutes": 30,
           "last_check": "", "last_result": ""}
    try:
        with open(update_config_path(), encoding="utf-8") as f:
            cfg.update(json.load(f))
    except Exception:
        pass
    return cfg

def save_update_config(cfg):
    path = update_config_path()
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)

def _fetch(url, timeout=20):
    parsed = urllib.request.urlparse(url)
    if parsed.scheme != "https" and parsed.hostname not in ("127.0.0.1", "localhost"):
        raise ValueError("更新地址必须使用 https")
    req = urllib.request.Request(url, headers={"User-Agent": f"jiedeng-crm/{VERSION}"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read(25 * 1024 * 1024)

def check_for_update(install=False, u=None):
    cfg = load_update_config()
    url = (cfg.get("url") or "").strip()
    if not url:
        raise ValueError("尚未设置更新源地址")
    manifest = json.loads(_fetch(url).decode("utf-8"))
    new_version = str(manifest.get("version") or "")
    result = {"current": VERSION, "latest": new_version,
              "notes": manifest.get("notes", ""), "update_available": False}
    cfg["last_check"] = time.strftime("%Y-%m-%d %H:%M:%S")
    if not new_version or _version_tuple(new_version) <= _version_tuple(VERSION):
        cfg["last_result"] = f"已是最新版本 v{VERSION}"
        save_update_config(cfg)
        return result
    result["update_available"] = True
    if not install:
        cfg["last_result"] = f"发现新版本 v{new_version}，等待安装"
        save_update_config(cfg)
        return result
    pkg_url = manifest.get("url") or ""
    if not pkg_url:
        raise ValueError("更新清单里没有升级包地址")
    raw = _fetch(pkg_url, timeout=60)
    expected = (manifest.get("sha256") or "").strip().lower()
    if expected and hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("升级包校验失败（sha256 不一致），已拒绝安装")
    actor = u or {"username": "自动升级"}
    installed = perform_upgrade("", pkg_url.rsplit("/", 1)[-1], actor, raw=raw)
    cfg["last_result"] = f"已自动升级到 v{installed['new_version']}（备份 {installed['backup']}）"
    save_update_config(cfg)
    result.update(installed); result["installed"] = True
    schedule_restart()
    return result

def auto_update_loop():
    while True:
        try:
            cfg = load_update_config()
            minutes = max(5, int(cfg.get("check_minutes") or 30))
            if cfg.get("url") and cfg.get("auto_install"):
                check_for_update(install=True)
        except Exception as e:
            try:
                cfg = load_update_config()
                cfg["last_check"] = time.strftime("%Y-%m-%d %H:%M:%S")
                cfg["last_result"] = f"自动检查失败：{e}"
                save_update_config(cfg)
            except Exception:
                pass
            minutes = 30
        time.sleep(minutes * 60)

HTML = r"""<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>捷登国内中心 · 客户CRM系统 · 内测版</title>
<style>
*{box-sizing:border-box}body{margin:0;font-family:"Microsoft YaHei","PingFang SC",Arial,sans-serif;background:#eef2f7;color:#1f2937}
a{color:#2563eb}.layout{display:flex;min-height:100vh}.side{width:210px;background:#0f172a;color:#fff;flex-shrink:0}
.brand{padding:20px 18px;border-bottom:1px solid #263248}.brand b{font-size:19px}.brand span{display:block;color:#9fb0c7;font-size:12px;margin-top:5px}
.nav{padding:12px 0}.nav button{display:block;width:100%;text-align:left;background:none;border:0;color:#dbe7f5;padding:13px 20px;font-size:15px;cursor:pointer}
.nav button.on{background:#1e3a5f;color:#fff}.main{flex:1;min-width:0}.top{height:56px;background:#fff;display:flex;align-items:center;justify-content:space-between;padding:0 22px;border-bottom:1px solid #dde5ef}
.top h1{font-size:18px;margin:0}.content{padding:20px}.cards{display:grid;grid-template-columns:repeat(5,1fr);gap:14px;margin-bottom:16px}
.card,.panel{background:#fff;border-radius:10px;padding:16px;box-shadow:0 1px 3px rgba(15,23,42,.06)}.card small{color:#64748b}.card b{display:block;font-size:30px;margin-top:8px;color:#2563eb}
.card.red b{color:#dc2626}.card.orange b{color:#d97706}.card.dark b{color:#111827}.panel{margin-bottom:16px;overflow:auto}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{padding:9px 10px;border-bottom:1px solid #e5edf5;text-align:left;white-space:nowrap}
th{background:#f4f8fc;color:#475569}.empty{text-align:center;color:#64748b;padding:22px}.btn{background:#2563eb;color:#fff;border:0;border-radius:6px;padding:8px 14px;cursor:pointer}
.btn.g{background:#fff;color:#334155;border:1px solid #cbd5e1}.btn.r{background:#dc2626}.btn.s{padding:4px 9px;font-size:13px}
.toolbar{display:flex;gap:9px;flex-wrap:wrap;margin-bottom:13px;align-items:center}input,select,textarea{padding:8px;border:1px solid #cbd5e1;border-radius:6px;font:inherit}
.tabs button{border:1px solid #cbd5e1;background:#fff;padding:8px 14px;cursor:pointer}.tabs button.on{background:#2563eb;color:#fff}
.modal{position:fixed;inset:0;background:rgba(15,23,42,.5);display:none;align-items:flex-start;justify-content:center;padding:28px;z-index:9}
.modalbox{background:#fff;border-radius:12px;width:760px;max-width:96vw;max-height:90vh;overflow:auto;padding:22px}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}.grid label{font-size:13px;color:#475569}.grid input,.grid select,.grid textarea{width:100%;margin-top:5px}
.login{max-width:380px;margin:12vh auto;background:#fff;padding:30px;border-radius:14px;box-shadow:0 8px 30px rgba(0,0,0,.1)}
.login input{width:100%;margin:8px 0 14px}.cal{display:grid;grid-template-columns:repeat(7,1fr);gap:6px}.day{min-height:82px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:7px;padding:6px;font-size:12px}
.tag{display:inline-block;background:#dbeafe;color:#1d4ed8;border-radius:10px;padding:1px 7px;margin:2px}.tag.end{background:#fee2e2;color:#b91c1c}
@media(max-width:900px){.side{width:64px}.brand b,.brand span,.nav button{font-size:12px;padding-left:8px}.cards{grid-template-columns:repeat(2,1fr)}.grid{grid-template-columns:1fr}}
</style></head><body><div id="app"></div>
<div class="modal" id="modal"><div class="modalbox" id="modalbox"></div></div>
<script>
const SEG=["疗休养","企退","春秋游活动","党员活动","其他旅游业务"];
const NAT=["独立招标","入围标","直接委托","框架协议","询价比选","单一来源","其他"];
let me=null,page="工作台",custTab="机构列表",cache={},assignable=[];
const myRoles=()=>me?(me.roles&&me.roles.length?me.roles:[me.role]):[];
const hasRole=(...rs)=>rs.some(r=>myRoles().includes(r));
const seesAll=()=>hasRole("管理员","主管","销售"), canWrite=()=>hasRole("管理员","主管","销售","操作员");
const roleLabel=r=>r=="操作员"?"操作员（计调）":r=="普通用户"?"普通访问":r;
const rolesText=u=>(u.roles&&u.roles.length?u.roles:[u.role]).map(roleLabel).join(" + ");
const $=s=>document.querySelector(s), esc=s=>String(s??"").replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const money=n=>{n=+n||0;return n>=10000?"¥"+(n/10000).toFixed(1).replace(/\.0$/,"")+"万":"¥"+n.toLocaleString()};
async function api(url,opt={}){let r=await fetch(url,{headers:{"Content-Type":"application/json"},...opt});
 let d=await r.json().catch(()=>({}));if(!r.ok)throw new Error(d.error||"请求失败");return d}
function loginView(){$("#app").innerHTML=`<div class="login"><h2>捷登国内中心</h2><p>客户CRM系统 · 内测版</p>
<label>账号</label><input id="u" value="admin"><label>密码</label><input id="p" type="password" placeholder="请输入密码">
<button class="btn" style="width:100%" onclick="doLogin()">登录</button><p style="color:#64748b;font-size:13px">首次登录请使用管理员提供的账号，并立即修改默认密码。</p></div>`}
async function doLogin(){try{me=await api("/api/login",{method:"POST",body:JSON.stringify({username:$("#u").value,password:$("#p").value})});shell()}catch(e){alert(e.message)}}
async function logout(){await api("/api/logout",{method:"POST",body:"{}"});me=null;loginView()}
function shell(){if(me&&me.must_change_password){$("#app").innerHTML='<div class="login"><h2>请先修改密码</h2><p>这是首次登录或管理员刚重置了密码，修改后才能进入系统。新密码至少8位，不能使用默认密码。</p><div id="content"></div></div>';changePw(true);return}$("#app").innerHTML=`<div class="layout"><aside class="side"><div class="brand"><b>捷登国内中心</b><span>客户CRM系统 · 内测版</span></div>
<div class="nav">${["工作台","机构客户","待办提醒","采购日历","用户管理"].map(x=>`<button class="${page==x?"on":""}" onclick="go('${x}')">${x}</button>`).join("")}</div></aside>
<div class="main"><div class="top"><h1>${page}</h1><div>${esc(me.display_name||me.username)}（${esc(rolesText(me))}）
<span style="color:#64748b;font-size:13px">v4.2</span> ${hasRole("管理员")?'<button class="btn g s" onclick="upgradePage()">系统升级</button>':""}
<button class="btn g s" onclick="changePw()">改密码</button> <button class="btn g s" onclick="logout()">退出</button></div></div>
<div class="content" id="content">加载中…</div></div></div>`;render()}
function go(p){page=p;shell()}
async function load(res){cache[res]=await api("/api/"+res);return cache[res]}
function table(head,rows){return `<table><tr>${head.map(h=>`<th>${h}</th>`).join("")}</tr>${rows||""}</table>${rows?"":'<div class="empty">暂无数据</div>'}`}
async function render(){try{
 if(page=="工作台")return workbench(); if(page=="机构客户")return customersPage();
 if(page=="待办提醒")return todosPage(); if(page=="采购日历")return procPage(); if(page=="用户管理")return usersPage();
}catch(e){$("#content").innerHTML="加载失败："+esc(e.message)}}
async function workbench(){let d=await api("/api/overview"),s=d.stats;
 $("#content").innerHTML=`<div class="cards">
 ${[["合作中机构",s.cooperating,""],["待办任务",s.todos_pending,""],["已逾期",s.overdue,"red"],["本周到期",s.due_week,"orange"],["跟进记录",s.followups,"dark"]]
 .map(x=>`<div class="card ${x[2]}"><small>${x[0]}</small><b>${x[1]}</b></div>`).join("")}</div>
 <div class="panel"><h3>近期跟进任务（按到期日排序）</h3>${table(["到期日","机构","任务","类型","负责人","状态"],
 d.recent_todos.map(t=>`<tr><td>${esc(t.due_date)}</td><td>${esc(t.customer_name)}</td><td>${esc(t.title)}</td><td>${esc(t.todo_type)}</td><td>${esc(t.owner)}</td><td>${esc(t.status)}</td></tr>`).join(""))}</div>
 <div class="panel"><h3>本月启动的采购窗口</h3>${table(["启动日","机构","业务","结束日","状态"],
 d.month_procurement.map(t=>`<tr><td>${esc(t.start_date)}</td><td>${esc(t.customer_name)}</td><td>${esc(t.business_segment)} ${esc(t.title)}</td><td>${esc(t.end_date)}</td><td>${esc(t.status)}</td></tr>`).join(""))}</div>
 <div class="panel"><h3>五大业务板块统计</h3>${table(["业务板块","商机数","商机金额","预计人数","已成交数","已成交金额"],
 d.segments.map(x=>`<tr><td>${x.segment}</td><td>${x.count}</td><td>${money(x.amount)}</td><td>${x.people}</td><td>${x.won_count}</td><td>${money(x.won_amount)}</td></tr>`).join(""))}</div>
 <div class="panel"><h3>年度业务统计（近5年）</h3>${table(["年度","商机数","金额","预计人数"],
 d.annual.map(x=>`<tr><td>${x.year}</td><td>${x.count}</td><td>${money(x.amount)}</td><td>${x.people}</td></tr>`).join(""))}</div>`}
const FORMS={
 customers:[["name","单位名称"],["parent_org","所属集团/上级单位"],["org_type","单位性质","sel",["机关","事业单位","国企","工会","协会","学校","医院","企业","其他"]],
 ["region","所在地区"],["main_leader","主要负责人"],["supervisor_leader","分管负责人"],["contact_name","具体业务联络人"],
 ["contact_title","联络人职务"],["contact_phone","联络人电话"],["contact_email","联络人邮箱"],["contact_wechat","联络人微信"],
 ["cooperation_status","合作状态","sel",["合作中","潜在客户","已暂停","已流失"]],["business_nature","业务性质","sel",NAT],
 ["sales_user_id","负责销售","user","销售"],["operator_user_id","负责操作员","user","操作员"],
 ["overview","单位简况","area"],["notes","备注","area"]],
 opportunities:[["customer_name","单位名称"],["title","商机名称"],["business_segment","业务板块","sel",SEG],
 ["business_nature","业务性质","sel",NAT],["stage","阶段","sel",["初步接触","已出方案","洽谈/投标","已成交","已结束","已流失"]],
 ["amount","金额(元)","number"],["people","预计出行人数","number"],["destination","目的地/线路"],["travel_date","预计出行日期","date"],["owner","负责人"],["notes","备注","area"]],
 process_records:[["customer_name","单位名称"],["record_type","记录类型","sel",["交接记录","销售记录","对接记录","跟进记录"]],
 ["record_date","记录日期","date"],["contact_person","客户对接人"],["our_person","我方人员"],["method","沟通方式","sel",["微信","电话","面访","邮件","会议","其他"]],
 ["content","记录内容","area"],["next_action","下一步","area"]],
 todos:[["customer_name","单位名称"],["title","任务"],["todo_type","类型","sel",["跟进","采购","投标","出行","回访","其他"]],
 ["owner","负责人"],["due_date","到期日","date"],["status","状态","sel",["待办","进行中","已完成"]],["notes","备注","area"]],
 procurement:[["customer_name","单位名称"],["title","采购事项"],["business_segment","业务板块","sel",SEG],
 ["business_nature","业务性质","sel",NAT],["start_date","启动日","date"],["end_date","结束日","date"],
 ["status","状态","sel",["未启动","进行中","已结束","已取消"]],["owner","负责人"],["notes","备注","area"]],
 users:[["username","登录账号"],["display_name","姓名"],["roles","权限（可多选叠加）","roles"],
 ["enabled","启用(1/0)"],["password","密码（新建必填，编辑留空不改）","password"]]};
function openForm(res,row={}){let f=FORMS[res];
 $("#modalbox").innerHTML=`<h3>${row.id?"编辑":"新增"}</h3><form id="f"><div class="grid">${f.map(x=>{
  let v=esc(row[x[0]]??"");
  if(x[2]=="roles"){let cur=(row.roles?String(row.roles).split(","):[row.role]).filter(Boolean);
   let all=["管理员","主管","销售","操作员","普通用户"];
   return `<label>${x[1]}<div style="margin-top:6px;display:flex;flex-wrap:wrap;gap:10px">${all.map(r=>{
     let dis=(r=="管理员"&&!hasRole("管理员"))?"disabled":"";
     return `<label style="font-size:14px;color:#1f2937"><input type="checkbox" name="roles" value="${r}" ${cur.includes(r)?"checked":""} ${dis}> ${roleLabel(r)}</label>`}).join("")}</div>
     <small style="color:#64748b">主管可与销售/操作员等叠加给同一账号；${hasRole("管理员")?"":"主管不能授予管理员权限。"}</small></label>`}
  if(x[2]=="user"){let opts=assignable.filter(a=>((a.roles||"").split(",").includes(x[3])||a.role==x[3])||a.id==row[x[0]]);
   return `<label>${x[1]}<select name="${x[0]}" ${seesAll()?"":"disabled"}><option value="">未指派</option>${opts.map(a=>`<option value="${a.id}" ${a.id==row[x[0]]?"selected":""}>${esc(a.display_name||a.username)}（${esc(a.username)}）</option>`).join("")}</select></label>`}
  if(x[2]=="sel")return `<label>${x[1]}<select name="${x[0]}">${x[3].map(o=>`<option ${o==row[x[0]]?"selected":""}>${o}</option>`).join("")}</select></label>`;
  if(x[2]=="area")return `<label>${x[1]}<textarea name="${x[0]}" rows="3">${v}</textarea></label>`;
  return `<label>${x[1]}<input name="${x[0]}" type="${x[2]||"text"}" value="${v}"></label>`}).join("")}</div>
 <p><button class="btn">保存</button> <button type="button" class="btn g" onclick="closeM()">取消</button></p></form>`;
 $("#modal").style.display="flex";
 $("#f").onsubmit=async e=>{e.preventDefault();let fd=new FormData(e.target);let data=Object.fromEntries(fd);
  if(res=="users"){data.roles=fd.getAll("roles");if(!data.roles.length){alert("请至少勾选一个权限");return}}
  try{await api("/api/"+res+(row.id?"/"+row.id:""),{method:row.id?"PUT":"POST",body:JSON.stringify(data)});closeM();render()}catch(err){alert(err.message)}}}
function closeM(){$("#modal").style.display="none"}
async function del(res,id){if(!confirm("确定删除这条记录？"))return;await api(`/api/${res}/${id}`,{method:"DELETE"});render()}
function editRow(res,id){openForm(res,(cache[res]||[]).find(x=>x.id==id)||{})}
function ioBar(res){return `<a class="btn g s" href="/api/template/${res}.csv">下载导入模板</a>
 ${seesAll()?`<label class="btn g s">批量导入CSV<input type="file" accept=".csv" hidden onchange="importCsv('${res}',this)"></label>`:""}
 <a class="btn g s" href="/api/export/${res}.csv">批量导出CSV</a>`}
async function importCsv(res,input){let file=input.files[0];if(!file)return;let text=await file.text();
 try{let d=await api("/api/import/"+res,{method:"POST",body:JSON.stringify({csv:text})});
 alert(`导入完成：成功 ${d.imported} 条，跳过 ${d.skipped} 条`+(d.errors.length?"\n"+d.errors.join("\n"):""));render()}catch(e){alert(e.message)}}
async function customersPage(){try{assignable=await api("/api/assignable-users")}catch(e){assignable=[]}
 let tabs=["机构列表","商机","销售过程记录"];
 let head=`<div class="toolbar tabs">${tabs.map(t=>`<button class="${custTab==t?"on":""}" onclick="custTab='${t}';render()">${t}</button>`).join("")}</div>`;
 if(custTab=="机构列表"){let rows=await load("customers");
  $("#content").innerHTML=head+`<div class="panel"><div class="toolbar"><input id="q" placeholder="搜索单位/联络人/地区" oninput="filterCust()">
  ${seesAll()?`<button class="btn" onclick="openForm('customers')">新增机构客户</button>`:""}${ioBar("customers")}</div>
  ${hasRole("操作员")&&!seesAll()?'<p style="color:#64748b">你只能看到指派给你的客户；如有客户未显示，请联系销售或管理员在客户编辑里把“负责操作员”指派给你。</p>':""}
  ${!canWrite()?'<p style="color:#64748b">只读权限：只能查看指派给你的客户。</p>':""}
  <div id="ct">${custTable(rows)}</div></div>`}
 else if(custTab=="商机"){let rows=await load("opportunities");
  $("#content").innerHTML=head+`<div class="panel"><div class="toolbar">${canWrite()?`<button class="btn" onclick="openForm('opportunities')">新增商机</button>`:""}${ioBar("opportunities")}</div>
  ${table(["单位","商机","业务板块","业务性质","阶段","金额","人数","目的地/线路","出行日期","负责人","操作"],
  rows.map(r=>`<tr><td>${esc(r.customer_name)}</td><td>${esc(r.title)}</td><td>${esc(r.business_segment)}</td><td>${esc(r.business_nature)}</td><td>${esc(r.stage)}</td><td>${money(r.amount)}</td><td>${r.people||0}</td><td>${esc(r.destination)}</td><td>${esc(r.travel_date)}</td><td>${esc(r.owner)}</td>
  <td>${canWrite()?`<button class="btn g s" onclick="editRow('opportunities',${r.id})">编辑</button> <button class="btn r s" onclick="del('opportunities',${r.id})">删除</button>`:""}</td></tr>`).join(""))}</div>`}
 else{let rows=await load("process_records");
  $("#content").innerHTML=head+`<div class="panel"><div class="toolbar">${canWrite()?`<button class="btn" onclick="openForm('process_records')">新增记录</button>`:""}${ioBar("process_records")}</div>
  <p style="color:#64748b">客户主对接人填“交接记录”，销售对接人填“销售记录”，团队操作人填“对接记录”。</p>
  ${table(["日期","单位","类型","客户对接人","我方人员","方式","内容","下一步","操作"],
  rows.map(r=>`<tr><td>${esc(r.record_date)}</td><td>${esc(r.customer_name)}</td><td>${esc(r.record_type)}</td><td>${esc(r.contact_person)}</td><td>${esc(r.our_person)}</td><td>${esc(r.method)}</td><td>${esc(r.content)}</td><td>${esc(r.next_action)}</td>
  <td>${canWrite()?`<button class="btn g s" onclick="editRow('process_records',${r.id})">编辑</button> <button class="btn r s" onclick="del('process_records',${r.id})">删除</button>`:""}</td></tr>`).join(""))}</div>`}}
function custTable(rows){return table(["单位名称","单位性质","地区","主要负责人","分管负责人","联络人","电话","微信","合作状态","业务性质","负责销售","负责操作员","操作"],
 rows.map(r=>`<tr><td><b>${esc(r.name)}</b><br><small>${esc(r.parent_org)}</small></td><td>${esc(r.org_type)}</td><td>${esc(r.region)}</td>
 <td>${esc(r.main_leader)}</td><td>${esc(r.supervisor_leader)}</td><td>${esc(r.contact_name)} ${esc(r.contact_title)}</td><td>${esc(r.contact_phone)}</td>
 <td>${esc(r.contact_wechat)}</td><td>${esc(r.cooperation_status)}</td><td>${esc(r.business_nature)}</td>
 <td>${esc(r.sales_name||r.sales_username||"未指派")}</td><td>${esc(r.operator_name||r.operator_username||"未指派")}</td>
 <td>${canWrite()?`<button class="btn g s" onclick="editRow('customers',${r.id})">编辑</button>`:""} ${hasRole("管理员")?`<button class="btn r s" onclick="del('customers',${r.id})">删除</button>`:""}</td></tr>`).join(""))}
function filterCust(){let q=$("#q").value;$("#ct").innerHTML=custTable(cache.customers.filter(r=>JSON.stringify(r).includes(q)))}
async function todosPage(filter="全部"){let rows=await load("todos");let today=new Date().toISOString().slice(0,10);
 let week=new Date(Date.now()+7*864e5).toISOString().slice(0,10);
 let show=rows.filter(r=>filter=="全部"||(filter=="已逾期"&&r.status!="已完成"&&r.due_date<today)||
 (filter=="本周到期"&&r.status!="已完成"&&r.due_date>=today&&r.due_date<=week)||(filter=="已完成"&&r.status=="已完成"));
 $("#content").innerHTML=`<div class="panel"><div class="toolbar">${["全部","已逾期","本周到期","已完成"].map(x=>`<button class="btn ${filter==x?"":"g"}" onclick="todosPage('${x}')">${x}</button>`).join("")}
 ${canWrite()?`<button class="btn" onclick="openForm('todos')">新增待办</button>`:""}${ioBar("todos")}</div>
 ${table(["到期日","机构","任务","类型","负责人","状态","操作"],show.map(r=>`<tr><td>${esc(r.due_date)}</td><td>${esc(r.customer_name)}</td>
 <td>${esc(r.title)}</td><td>${esc(r.todo_type)}</td><td>${esc(r.owner)}</td><td>${esc(r.status)}</td>
 <td>${canWrite()?`<button class="btn g s" onclick="editRow('todos',${r.id})">编辑</button> <button class="btn r s" onclick="del('todos',${r.id})">删除</button>`:""}</td></tr>`).join(""))}</div>`}
async function procPage(){let rows=await load("procurement");let now=new Date(),y=now.getFullYear(),m=now.getMonth();
 let first=new Date(y,m,1),days=new Date(y,m+1,0).getDate(),startDay=(first.getDay()+6)%7,cells=[];
 for(let i=0;i<startDay;i++)cells.push("<div class='day'></div>");
 for(let d=1;d<=days;d++){let ds=`${y}-${String(m+1).padStart(2,"0")}-${String(d).padStart(2,"0")}`;
  let tags=rows.filter(r=>r.start_date==ds).map(r=>`<span class="tag">启动 ${esc(r.customer_name)}</span>`).join("")+
   rows.filter(r=>r.end_date==ds).map(r=>`<span class="tag end">结束 ${esc(r.customer_name)}</span>`).join("");
  cells.push(`<div class="day"><b>${d}</b><br>${tags}</div>`)}
 $("#content").innerHTML=`<div class="panel"><h3>${y}年${m+1}月采购日历</h3><div class="cal">${cells.join("")}</div></div>
 <div class="panel"><div class="toolbar">${canWrite()?`<button class="btn" onclick="openForm('procurement')">新增采购窗口</button>`:""}${ioBar("procurement")}</div>
 ${table(["启动日","结束日","机构","采购事项","业务板块","业务性质","状态","负责人","操作"],
 rows.map(r=>`<tr><td>${esc(r.start_date)}</td><td>${esc(r.end_date)}</td><td>${esc(r.customer_name)}</td><td>${esc(r.title)}</td>
 <td>${esc(r.business_segment)}</td><td>${esc(r.business_nature)}</td><td>${esc(r.status)}</td><td>${esc(r.owner)}</td>
 <td>${canWrite()?`<button class="btn g s" onclick="editRow('procurement',${r.id})">编辑</button> <button class="btn r s" onclick="del('procurement',${r.id})">删除</button>`:""}</td></tr>`).join(""))}</div>`}
async function usersPage(){if(!hasRole("管理员","主管")){$("#content").innerHTML='<div class="panel">只有管理员和主管可以管理用户。</div>';return}
 let rows=await load("users");
 $("#content").innerHTML=`<div class="panel"><div class="toolbar"><button class="btn" onclick="openForm('users')">新增用户</button></div>
 <p style="color:#64748b">${hasRole("管理员")?"管理员拥有全部权限。":"你是主管：可以新增/编辑/停用/重置密码/删除除管理员以外的用户，不能创建管理员、不能修改管理员账号。"}一个账号可叠加多个权限，例如“主管 + 销售”“主管 + 操作员（计调）”。</p>
 ${table(["账号","姓名","权限","状态","操作"],rows.map(r=>{let isAdm=(r.roles||r.role||"").split(",").includes("管理员");
  let canEdit=hasRole("管理员")||!isAdm;
  return `<tr><td>${esc(r.username)}</td><td>${esc(r.display_name)}</td><td>${esc(rolesText(r))}</td>
 <td>${r.enabled?"启用":"停用"}</td><td>${canEdit?`<button class="btn g s" onclick="editRow('users',${r.id})">编辑/重置密码</button>
 <button class="btn r s" onclick="del('users',${r.id})">删除</button>`:'<span style="color:#94a3b8">管理员账号，主管不可修改</span>'}</td></tr>`}).join(""))}</div>`}
function changePw(forced=false){$("#modalbox").innerHTML=`<h3>${forced?"首次登录请修改密码":"修改密码"}</h3><form id="f"><div class="grid">
<label>原密码<input name="old" type="password" required></label><label>新密码（至少8位）<input name="new" type="password" required minlength="8"></label></div>
<p><button class="btn">保存</button>${forced?"":' <button type="button" class="btn g" onclick="closeM()">取消</button>'}</p></form>`;
 $("#modal").style.display="flex";$("#f").onsubmit=async e=>{e.preventDefault();let d=Object.fromEntries(new FormData(e.target));
 try{await api("/api/change-password",{method:"POST",body:JSON.stringify(d)});me.must_change_password=0;alert("密码已修改");closeM();shell()}catch(err){alert(err.message)}}}
async function upgradePage(){let d={version:"?",backups:[]};
 try{d=await api("/api/backups")}catch(e){alert(e.message);return}
 let cfg=d.update_config||{};
 $("#modalbox").innerHTML=`<h3>系统升级（当前版本 v${esc(d.version)}）</h3>
 <div style="background:#f0f7ff;border:1px solid #bfdbfe;border-radius:8px;padding:12px;margin-bottom:14px">
 <b>自动同步升级</b>
 <p style="color:#475569;margin:6px 0">设置更新源地址后，系统会定时检查新版，发现新版自动下载、校验、备份、安装并重启，不用人工操作，客户数据不动。</p>
 <p><input id="upurl" style="width:100%" placeholder="更新源清单地址 https://…/version.json" value="${esc(cfg.url||"")}"></p>
 <p><label><input type="checkbox" id="upauto" ${cfg.auto_install?"checked":""}> 发现新版自动安装</label>
 每 <input id="upmins" type="number" min="5" max="1440" style="width:70px" value="${cfg.check_minutes||30}"> 分钟检查一次</p>
 <p><button class="btn" onclick="saveUpdateCfg()">保存设置</button>
 <button class="btn g" onclick="checkUpdate(false)">立即检查</button>
 <button class="btn g" onclick="checkUpdate(true)">检查并自动安装</button></p>
 <p style="color:#64748b;font-size:13px">上次检查：${esc(cfg.last_check||"从未")} ${esc(cfg.last_result||"")}</p></div>
 <h4>手动升级</h4>
 <p style="color:#475569">选择我提供的新版升级包 zip，系统会自动：①备份数据库和当前程序 ②替换程序文件（<b>不动你的客户数据</b>）③自动重启服务。同事刷新页面即可使用新版，整个过程约几秒。</p>
 <p><input type="file" id="upfile" accept=".zip,.py"></p>
 <p><button class="btn" onclick="doUpgrade()">开始升级</button> <button class="btn g" onclick="closeM()">取消</button></p>
 <h4>升级备份（可回退程序版本，数据不动）</h4>
 ${d.backups.length?table(["备份","旧程序","含数据备份","操作"],d.backups.map(b=>`<tr><td>${esc(b.name)}</td><td>${esc(b.program)}</td><td>${b.has_db?"是":"否"}</td>
 <td><button class="btn g s" onclick="doRollback('${esc(b.name)}')">回退到此版本</button></td></tr>`).join("")):'<p style="color:#64748b">暂无备份，首次升级时会自动创建。</p>'}`;
 $("#modal").style.display="flex"}
function waitRestart(msg){$("#modalbox").innerHTML=`<h3>${msg}</h3><p>服务正在自动重启，页面将在几秒后自动刷新…</p>`;
 let n=0;let t=setInterval(async()=>{n++;try{await api("/api/me");clearInterval(t);location.reload()}catch(e){if(n>30){clearInterval(t);alert("重启时间较长，请手动刷新页面；如打不开，请到主机上双击启动CRM-8766.bat")}}},1000)}
async function doUpgrade(){let f=$("#upfile").files[0];if(!f){alert("请先选择升级包 zip 文件");return}
 if(!confirm("确定升级？系统会先自动备份数据和当前程序，再替换程序并自动重启。"))return;
 let buf=new Uint8Array(await f.arrayBuffer()),bin="";for(let i=0;i<buf.length;i+=8192)bin+=String.fromCharCode.apply(null,buf.subarray(i,i+8192));
 try{let d=await api("/api/upgrade",{method:"POST",body:JSON.stringify({filename:f.name,file_b64:btoa(bin)})});
 waitRestart(`已从 v${d.old_version} 升级到 v${d.new_version}（备份：${d.backup}）`)}catch(e){alert("升级失败："+e.message)}}
async function saveUpdateCfg(){try{await api("/api/update-config",{method:"POST",body:JSON.stringify(
 {url:$("#upurl").value.trim(),auto_install:$("#upauto").checked,check_minutes:+$("#upmins").value})});
 alert("自动升级设置已保存")}catch(e){alert(e.message)}}
async function checkUpdate(install){await saveUpdateCfgSilent();
 try{let d=await api("/api/update-check",{method:"POST",body:JSON.stringify({install})});
 if(d.installed)waitRestart(`已自动升级到 v${d.new_version}（备份：${d.backup}）`);
 else if(d.update_available)alert(`发现新版本 v${d.latest}${d.notes?"："+d.notes:""}，点“检查并自动安装”即可升级`);
 else alert(`已是最新版本 v${d.current}`)}catch(e){alert("检查更新失败："+e.message)}}
async function saveUpdateCfgSilent(){try{await api("/api/update-config",{method:"POST",body:JSON.stringify(
 {url:$("#upurl").value.trim(),auto_install:$("#upauto").checked,check_minutes:+$("#upmins").value})})}catch(e){}}
async function doRollback(name){if(!confirm("确定回退程序到 "+name+"？客户数据不会被动，服务会自动重启。"))return;
 try{await api("/api/rollback",{method:"POST",body:JSON.stringify({backup:name})});waitRestart("已回退程序版本")}catch(e){alert("回退失败："+e.message)}}
(async()=>{try{me=await api("/api/me");shell()}catch(e){loginView()}})();
</script></body></html>"""

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args): sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))
    def security_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")
    def cookie_secure(self):
        if os.environ.get("CRM_COOKIE_SECURE") == "1": return True
        # 仅在明确信任反向代理时，才采信 X-Forwarded-Proto
        return (os.environ.get("CRM_TRUST_PROXY") == "1"
                and (self.headers.get("X-Forwarded-Proto") or "").lower() == "https")
    def session_cookie(self, token, max_age):
        secure = "; Secure" if self.cookie_secure() else ""
        return f"crm_session={token}; HttpOnly; Path=/; SameSite=Lax; Max-Age={max_age}{secure}"
    def send_json(self, obj, code=200, cookie=None):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.security_headers()
        if cookie: self.send_header("Set-Cookie", cookie)
        self.end_headers(); self.wfile.write(body)
    def send_text(self, text, ctype="text/html; charset=utf-8", filename=None):
        body = text.encode("utf-8-sig") if filename else text.encode()
        self.send_response(200); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body))); self.security_headers()
        if filename: self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers(); self.wfile.write(body)
    def body_json(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b"{}"
        return json.loads(raw.decode() or "{}")
    def current_user(self):
        cookie = self.headers.get("Cookie") or ""
        token = ""
        for part in cookie.split(";"):
            if part.strip().startswith("crm_session="): token = part.strip().split("=", 1)[1]
        sess = SESSIONS.get(token)
        if not sess or sess[1] < time.time(): return None
        with DBOBJ.conn() as c:
            r = c.execute("SELECT id,username,display_name,role,roles,enabled,must_change_password FROM users WHERE id=? AND enabled=1", (sess[0],)).fetchone()
        if not r: return None
        d = dict(r); d["roles"] = user_roles(d); return d
    def require_user(self, allow_must_change=False):
        u = self.current_user()
        if not u:
            self.send_json({"error": "请先登录"}, 401); return None
        if u.get("must_change_password") and not allow_must_change:
            self.send_json({"error": "请先修改默认/临时密码", "must_change_password": 1}, 403); return None
        return u
    def do_GET(self):
        path = unquote(urlparse(self.path).path)
        try:
            if path in ("/", "/index.html"): return self.send_text(HTML)
            if path == "/api/me":
                u = self.require_user(allow_must_change=True)
                if u: self.send_json(u)
                return
            if path == "/api/overview":
                u = self.require_user()
                if u: self.send_json(overview(u))
                return
            if path == "/api/version":
                if not self.require_user(): return
                return self.send_json({"version": VERSION})
            if path == "/api/backups":
                u = self.require_user()
                if not u: return
                if not is_admin(u): return self.send_json({"error": "只有管理员可以查看升级备份"}, 403)
                return self.send_json({"version": VERSION, "backups": list_backups(), "update_config": load_update_config()})
            if path == "/api/assignable-users":
                if not self.require_user(): return
                with DBOBJ.conn() as c:
                    return self.send_json(rows_to_dicts(c.execute(
                        "SELECT id,username,display_name,role,roles FROM users WHERE enabled=1 ORDER BY id").fetchall()))
            if path.startswith("/api/export/") or path.startswith("/api/template/"):
                u = self.require_user()
                if not u: return
                kind, name = path.split("/")[2], path.split("/")[3].replace(".csv", "")
                if name not in FIELDS: return self.send_json({"error": "未知类型"}, 404)
                if kind == "template":
                    header = ",".join(label for _, label in FIELDS[name])
                    return self.send_text(header + "\n" + TEMPLATES[name] + "\n",
                                           "text/csv; charset=utf-8", f"{name}-template.csv")
                return self.send_text(export_csv(name, u), "text/csv; charset=utf-8", f"{name}.csv")
            if path.startswith("/api/"):
                res = path.split("/")[2]
                if res in TABLES:
                    u = self.require_user()
                    if not u: return
                    if res == "users" and not can_manage_users(u):
                        return self.send_json({"error": "只有管理员和主管可以管理用户"}, 403)
                    return self.send_json(list_resource(res, u))
            self.send_json({"error": "未找到"}, 404)
        except Exception as e: self.send_json({"error": str(e)}, 500)
    def do_POST(self): self.handle_write("POST")
    def do_PUT(self): self.handle_write("PUT")
    def do_DELETE(self): self.handle_write("DELETE")
    def handle_write(self, method):
        path = unquote(urlparse(self.path).path)
        try:
            if path == "/api/login" and method == "POST":
                d = self.body_json()
                username = (d.get("username") or "").strip()
                key = (self.client_address[0], username.lower())
                now = time.time()
                with LOGIN_LOCK:
                    fails = [t for t in LOGIN_FAILS.get(key, []) if now - t < LOGIN_WINDOW]
                    LOGIN_FAILS[key] = fails
                    locked = len(fails) >= LOGIN_MAX_FAILS
                    wait_min = int((fails[0] + LOGIN_LOCKOUT - now) // 60) + 1 if locked else 0
                if locked:
                    return self.send_json({"error": f"登录失败次数过多，请约{wait_min}分钟后再试"}, 429)
                with DBOBJ.conn() as c:
                    r = c.execute("SELECT * FROM users WHERE username=? AND enabled=1", (username,)).fetchone()
                if not r or not check_password(d.get("password",""), r["password_hash"]):
                    with LOGIN_LOCK: LOGIN_FAILS.setdefault(key, []).append(now)
                    return self.send_json({"error": "账号或密码不正确，或账号已停用"}, 401)
                with LOGIN_LOCK: LOGIN_FAILS.pop(key, None)
                token = secrets.token_urlsafe(32)
                SESSIONS[token] = (r["id"], time.time() + SESSION_TTL)
                return self.send_json({"id": r["id"], "username": r["username"],
                    "display_name": r["display_name"], "role": r["role"],
                    "roles": user_roles(dict(r)),
                    "must_change_password": r["must_change_password"]},
                    cookie=self.session_cookie(token, SESSION_TTL))
            u = self.require_user(allow_must_change=(path in ("/api/logout", "/api/change-password")))
            if not u: return
            if path == "/api/logout":
                cookie = self.headers.get("Cookie") or ""
                for part in cookie.split(";"):
                    if part.strip().startswith("crm_session="):
                        SESSIONS.pop(part.strip().split("=", 1)[1], None)
                return self.send_json({"ok": True}, cookie=self.session_cookie("", 0))
            if path == "/api/change-password":
                d = self.body_json()
                with DBOBJ.conn() as c:
                    r = c.execute("SELECT password_hash FROM users WHERE id=?", (u["id"],)).fetchone()
                    if not check_password(d.get("old",""), r["password_hash"]):
                        return self.send_json({"error": "原密码不正确"}, 400)
                    validate_password(d.get("new",""), u["username"])
                    if check_password(d["new"], r["password_hash"]):
                        return self.send_json({"error": "新密码不能与原密码相同"}, 400)
                    c.execute("UPDATE users SET password_hash=?,must_change_password=0 WHERE id=?", (hash_password(d["new"]), u["id"]))
                # 改密码后，其他设备上的旧登录失效；当前会话保留
                cur = ""
                for part in (self.headers.get("Cookie") or "").split(";"):
                    if part.strip().startswith("crm_session="): cur = part.strip().split("=", 1)[1]
                for tok, (uid, _exp) in list(SESSIONS.items()):
                    if uid == u["id"] and tok != cur: SESSIONS.pop(tok, None)
                return self.send_json({"ok": True})
            if path == "/api/update-config" and method == "POST":
                if not is_admin(u):
                    return self.send_json({"error": "只有管理员可以设置自动升级"}, 403)
                d = self.body_json(); cfg = load_update_config()
                if "url" in d: cfg["url"] = (d.get("url") or "").strip()
                if "auto_install" in d: cfg["auto_install"] = bool(d["auto_install"])
                if "check_minutes" in d:
                    cfg["check_minutes"] = max(5, min(1440, int(d["check_minutes"] or 30)))
                save_update_config(cfg)
                return self.send_json({"ok": True, "config": cfg})
            if path == "/api/update-check" and method == "POST":
                if not is_admin(u):
                    return self.send_json({"error": "只有管理员可以检查更新"}, 403)
                d = self.body_json()
                return self.send_json(check_for_update(install=bool(d.get("install")), u=u))
            if path in ("/api/upgrade", "/api/rollback", "/api/restart") and method == "POST":
                if not is_admin(u):
                    return self.send_json({"error": "只有管理员可以升级系统"}, 403)
                if path == "/api/restart":
                    self.send_json({"ok": True, "message": "服务正在重启，几秒后刷新页面"})
                    schedule_restart()
                    return
                d = self.body_json()
                if path == "/api/upgrade":
                    result = perform_upgrade(d.get("file_b64", ""), d.get("filename", ""), u)
                    result["message"] = "升级包已安装，服务将自动重启"
                    self.send_json(result)
                    schedule_restart()
                    return
                result = perform_rollback(d.get("backup", ""), u)
                result["message"] = "已回退程序版本，服务将自动重启（数据未动）"
                self.send_json(result)
                schedule_restart()
                return
            parts = path.strip("/").split("/")
            if len(parts) >= 2 and parts[0] == "api":
                if parts[1] == "import" and len(parts) == 3 and method == "POST":
                    if parts[2] not in FIELDS: return self.send_json({"error": "未知类型"}, 404)
                    return self.send_json(import_csv(parts[2], self.body_json().get("csv", ""), u))
                res = parts[1]
                if res in TABLES:
                    if res == "users" and not can_manage_users(u):
                        return self.send_json({"error": "只有管理员和主管可以管理用户"}, 403)
                    if method == "POST":
                        save_resource(res, self.body_json(), u=u); return self.send_json({"ok": True})
                    if len(parts) == 3 and method == "PUT":
                        save_resource(res, self.body_json(), int(parts[2]), u=u); return self.send_json({"ok": True})
                    if len(parts) == 3 and method == "DELETE":
                        if res == "users" and int(parts[2]) == u["id"]:
                            return self.send_json({"error": "不能删除当前登录用户"}, 400)
                        if res == "users" and not is_admin(u):
                            with DBOBJ.conn() as c:
                                target = c.execute("SELECT role,roles FROM users WHERE id=?", (int(parts[2]),)).fetchone()
                            t_roles = [r.strip() for r in ((target["roles"] or target["role"]) if target else "").split(",")]
                            if "管理员" in t_roles:
                                return self.send_json({"error": "主管不能删除管理员账号"}, 403)
                        if res == "customers" and not is_admin(u):
                            return self.send_json({"error": "只有管理员可以删除机构客户"}, 403)
                        if not can_write(u):
                            return self.send_json({"error": "普通用户为只读权限，不能删除数据"}, 403)
                        with DBOBJ.conn() as c:
                            if res != "users" and not sees_all(u):
                                row = c.execute(f"SELECT customer_id, created_by FROM {TABLES[res]} WHERE id=?",
                                                (int(parts[2]),)).fetchone()
                                if not row:
                                    return self.send_json({"error": "记录不存在"}, 404)
                                if not (can_access_customer(c, u, row["customer_id"])
                                        and row["created_by"] == u["id"]):
                                    return self.send_json({"error": "操作员只能删除自己创建的记录"}, 403)
                            c.execute(f"DELETE FROM {TABLES[res]} WHERE id=?", (int(parts[2]),))
                        return self.send_json({"ok": True})
            self.send_json({"error": "未找到"}, 404)
        except PermissionError as e:
            self.send_json({"error": str(e)}, 403)
        except sqlite3.IntegrityError as e:
            self.send_json({"error": "数据重复或不完整：" + str(e)}, 400)
        except Exception as e:
            self.send_json({"error": str(e)}, 400)

def lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]; s.close(); return ip
    except Exception: return "127.0.0.1"

def main():
    global DBOBJ
    ap = argparse.ArgumentParser(description="捷登国内中心客户CRM")
    ap.add_argument("--host", default=os.environ.get("HOST", "0.0.0.0"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8765")))
    ap.add_argument("--db", default=os.environ.get("CRM_DB", DEFAULT_DB))
    args = ap.parse_args()
    global LAUNCH_ARGS
    LAUNCH_ARGS = ["--host", args.host, "--port", str(args.port), "--db", args.db]
    DBOBJ = DB(args.db)
    threading.Thread(target=auto_update_loop, daemon=True).start()
    print("=" * 56)
    print(f"捷登国内中心 · 客户CRM系统 · 内测版 v{VERSION} 已启动")
    print(f"本机访问：http://127.0.0.1:{args.port}/")
    print(f"局域网同事访问：http://{lan_ip()}:{args.port}/")
    print(f"数据文件：{os.path.abspath(args.db)}（备份时复制此文件，请先停止服务或用系统导出CSV）")
    print("默认管理员：admin（初始密码见使用说明，首次登录必须修改后才能进入系统）")
    print("按 Ctrl+C 停止服务。不要关闭此窗口，关闭后同事将无法访问。")
    print("=" * 56, flush=True)
    # 自动升级重启时，新进程可能在旧进程退出前启动，端口被占用时重试等待
    for attempt in range(30):
        try:
            server = ThreadingHTTPServer((args.host, args.port), Handler)
            break
        except OSError:
            if attempt == 29: raise
            time.sleep(0.5)
    server.serve_forever()

if __name__ == "__main__":
    main()

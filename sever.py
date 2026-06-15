import os
import json
import subprocess
from flask import Flask, jsonify, request, send_from_directory

# 【核心修改】动态获取当前脚本所在的绝对目录
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(__name__, static_folder=BASE_DIR)

# 1. 静态主页路由（使用绝对路径，再也不会 NOT FOUND）
@app.route('/')
def index():
    if not os.path.exists(os.path.join(BASE_DIR, 'index.html')):
        return f"错误：在目录 {BASE_DIR} 下未找到 index.html 文件！请检查文件是否上传。", 404
    return send_from_directory(BASE_DIR, 'index.html')

# 2. 获取实时流量数据接口
@app.route('/api/stats', methods=['GET'])
def get_stats():
    json_path = '/tmp/traffic.json'
    if not os.path.exists(json_path):
        return jsonify({"inbound_pkts": 0, "inbound_bytes": 0, "outbound_pkts": 0, "outbound_bytes": 0})
    try:
        with open(json_path, 'r') as f:
            data = json.load(f)
        return jsonify(data)
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

# 3. 获取防火墙自定义规则列表接口
@app.route('/api/firewall', methods=['GET'])
def list_rules():
    try:
        res = subprocess.run(['iptables', '-L', 'INPUT', '-n', '--line-numbers'], capture_output=True, text=True)
        lines = res.stdout.split('\n')
        rules = []
        for line in lines[2:]:
            if not line.strip(): continue
            parts = line.split()
            if len(parts) >= 5:
                rules.append({
                    "num": parts[0],
                    "target": parts[1],
                    "prot": parts[2],
                    "opt": parts[3],
                    "source": parts[4],
                    "destination": parts[5] if len(parts) > 5 else "anywhere",
                    "options": " ".join(parts[6:]) if len(parts) > 6 else ""
                })
        return jsonify({"status": "success", "rules": rules})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

# 4. 添加防火墙规则接口
@app.route('/api/firewall', methods=['POST'])
def add_rule():
    data = request.json
    protocol = data.get('protocol', 'tcp').lower()
    src = data.get('src', '')
    dst = data.get('dst', '')
    dport = data.get('dport', '')
    action = data.get('action', 'DROP').upper()

    cmd = ['iptables', '-A', 'INPUT']
    if protocol and protocol != 'all':
        cmd += ['-p', protocol]
    if src:
        cmd += ['-s', src]
    if dst:
        cmd += ['-d', dst]
    if dport and protocol in ['tcp', 'udp']:
        cmd += ['--dport', dport]
    cmd += ['-j', action]

    try:
        subprocess.run(cmd, check=True)
        return jsonify({"status": "success", "message": f"成功添加规则: {' '.join(cmd)}"})
    except subprocess.CalledProcessError as e:
        return jsonify({"status": "error", "message": f"规则添加失败: {str(e)}"}), 400

# 5. 删除防火墙规则接口
@app.route('/api/firewall/delete', methods=['POST'])
def delete_rule():
    data = request.json
    rule_num = data.get('num')
    if not rule_num:
        return jsonify({"status": "error", "message": "缺失规则行号"}), 400
    try:
        subprocess.run(['iptables', '-D', 'INPUT', str(rule_num)], check=True)
        return jsonify({"status": "success", "message": f"成功删除第 {rule_num} 行规则"})
    except subprocess.CalledProcessError as e:
        return jsonify({"status": "error", "message": "删除失败，可能规则已被更改"}), 400

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8080, debug=False)
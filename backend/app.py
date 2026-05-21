from flask import Flask, jsonify, request
from flask_cors import CORS
from collector import LogCollector, NginxLogParser
from analysis import LogAnalyzer

app = Flask(__name__)
CORS(app)

collector = LogCollector()
analyzer = LogAnalyzer()

logs_buffer = []
MAX_LOGS = 10000

stats_counters = {
    'total': 0,
    'anomalies': 0,
    'criticals': 0
}

@app.route('/api/status', methods=['GET'])
def get_status():
    info = collector.get_system_info()
    training_count = len(analyzer.training_data)
    buffer_size = analyzer.training_buffer_size
    
    ai_status = 'Trained' if analyzer.is_trained else f'Training ({training_count}/{buffer_size})'
    
    return jsonify({
        'status': 'Online',
        'os_info': info,
        'ai_status': ai_status
    })

@app.route('/api/logs', methods=['GET'])
def get_logs():
    return jsonify(logs_buffer)  # Return all collected logs

@app.route('/api/stats', methods=['GET'])
def get_stats():
    return jsonify({
        'totalLogs': stats_counters['total'],
        'anomalies': stats_counters['anomalies'],
        'criticals': stats_counters['criticals'],
        'os': collector.os_type
    })

@app.route('/api/ingest/filebeat', methods=['POST'])
def ingest_filebeat():
    global logs_buffer, stats_counters
    data = request.get_json()
    if not data:
        return jsonify({'error': 'No data received'}), 400

    entries = data if isinstance(data, list) else [data]
    parsed_count = 0

    for entry in entries:
        parsed = NginxLogParser.parse(entry)
        if not parsed:
            continue
        analyzed = analyzer.analyze(parsed)

        stats_counters['total'] += 1
        if analyzed['level'] == 'Anomaly':
            stats_counters['anomalies'] += 1
        elif analyzed['level'] == 'Critical':
            stats_counters['criticals'] += 1

        logs_buffer.insert(0, analyzed)
        parsed_count += 1

    if len(logs_buffer) > MAX_LOGS:
        logs_buffer = logs_buffer[:MAX_LOGS]

    return jsonify({'received': len(entries), 'parsed': parsed_count}), 201

if __name__ == '__main__':
    print("Starting Local AI-SIEM Backend...")
    app.run(host='0.0.0.0', port=5000, debug=True, use_reloader=False)

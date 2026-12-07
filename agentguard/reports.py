from urllib.parse import quote


def sarif(findings):
    results = []
    for item in findings:
        region = {'startLine': item['line']}
        location = {'artifactLocation': {'uri': quote(item['file'])}, 'region': region}
        results.append({
            'ruleId': item['rule'],
            'level': {'CRITICAL': 'error', 'HIGH': 'error', 'MEDIUM': 'warning',
                      'LOW': 'note', 'INFO': 'note'}[item['severity']],
            'message': {'text': item['remediation']},
            'locations': [{'physicalLocation': location}],
            'properties': {'confidence': item['confidence'], 'severity': item['severity']},
        })
    return {'version': '2.1.0', 'runs': [
        {'tool': {'driver': {'name': 'AgentGuard', 'version': '0.2.0'}}, 'results': results}
    ]}

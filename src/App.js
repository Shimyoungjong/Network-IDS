import React, { useState, useEffect, useRef } from 'react';
import { Play, Square, Download, Filter,Info, AlertTriangle, Shield, Activity } from 'lucide-react';

const PacketAnalyzer = () => {
  const [packets, setPackets] = useState([]);
  const [isCapturing, setIsCapturing] = useState(false);
  const [selectedPacket, setSelectedPacket] = useState(null);
  const [filter, setFilter] = useState('');
  const [stats, setStats] = useState({ total: 0, tcp: 0, udp: 0, icmp: 0, other: 0 });
  const [alerts, setAlerts] = useState([]);
  const [detectionStats, setDetectionStats] = useState({
    portScan: 0,
    synFlood: 0,
    largePacket: 0,
    suspicious: 0
  });
  const [connectionStatus, setConnectionStatus] = useState('disconnected');
  
  const wsRef = useRef(null);
  const reconnectTimeoutRef = useRef(null);
  const threatCountsRef = useRef({
    portScan: 0,
    synFlood: 0,
    largePacket: 0,
    suspicious: 0
  });

  // WebSocket 연결
  const connectWebSocket = () => {
    if (wsRef.current?.readyState === WebSocket.OPEN) {
      return;
    }

    setConnectionStatus('connecting');
    
    try {
      const ws = new WebSocket('ws://localhost:8000/ws');
      
      ws.onopen = () => {
        setConnectionStatus('connected');
      };
      
      ws.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data);
          
          // 백엔드에서 받은 패킷 데이터 처리
          if (data.packets && Array.isArray(data.packets)) {
            setPackets(prev => {
              const newPackets = data.packets.map(p => ({
                id: p.id || Date.now() + Math.random(),
                timestamp: p.timestamp || new Date().toLocaleTimeString(),
                protocol: p.protocol || 'UNKNOWN',
                srcIP: p.src_ip || p.srcIP || 'N/A',
                dstIP: p.dst_ip || p.dstIP || 'N/A',
                srcPort: p.src_port || p.srcPort || 0,
                dstPort: p.dst_port || p.dstPort || 0,
                length: p.length || 0,
                flags: p.flags || '',
                hasAnomalies: p.has_anomalies || p.hasAnomalies || false,
                info: p.info || `${p.protocol} packet`,
                rawData: p.raw_data || p.rawData || ''
              }));
              
              const allPackets = [...prev, ...newPackets].slice(-1000);
              
              // 패킷 배열에서 직접 통계 계산
              const calculatedStats = {
                total: allPackets.length,
                tcp: allPackets.filter(p => p.protocol === 'TCP').length,
                udp: allPackets.filter(p => p.protocol === 'UDP').length,
                icmp: allPackets.filter(p => p.protocol === 'ICMP').length,
                other: allPackets.filter(p => !['TCP', 'UDP', 'ICMP'].includes(p.protocol)).length
              };
              
              setStats(calculatedStats);
              
              return allPackets;
            });
          }
          
          // 위협 데이터 처리
          if (data.threats && Array.isArray(data.threats)) {
            const newAlerts = data.threats.map(t => ({
              id: Date.now() + Math.random(),
              timestamp: t.timestamp || new Date().toISOString(),
              type: t.type || 'UNKNOWN',
              severity: t.severity ? t.severity.toLowerCase() : 'medium',
              message: t.message || 'Unknown threat'
            }));
            
            if (newAlerts.length > 0) {
              setAlerts(prev => [...newAlerts, ...prev].slice(0, 100));
              
              // 위협 통계 누적 업데이트
              data.threats.forEach(t => {
                if (t.type === 'SYN_FLOOD') {
                  threatCountsRef.current.synFlood++;
                } else if (t.type === 'PORT_SCAN') {
                  threatCountsRef.current.portScan++;
                } else if (t.type === 'LARGE_PACKET') {
                  threatCountsRef.current.largePacket++;
                } else if (t.type === 'SUSPICIOUS_FLAG') {
                  threatCountsRef.current.suspicious++;
                }
              });
              
              // 화면에 표시
              setDetectionStats({ ...threatCountsRef.current });
            }
          }
          
          // 통계는 패킷 배열에서 직접 계산하므로 백엔드 통계는 무시
          // (위에서 이미 계산됨)
          
        } catch {
          // 파싱 오류 무시
        }
      };
      
      ws.onerror = () => {
        setConnectionStatus('error');
      };
      
      ws.onclose = () => {
        setConnectionStatus('disconnected');
        
        if (isCapturing) {
          reconnectTimeoutRef.current = setTimeout(() => {
            connectWebSocket();
          }, 3000);
        }
      };
      
      wsRef.current = ws;
      
    } catch {
      setConnectionStatus('error');
    }
  };

  // WebSocket 연결 해제
  const disconnectWebSocket = () => {
    if (reconnectTimeoutRef.current) {
      clearTimeout(reconnectTimeoutRef.current);
    }
    
    if (wsRef.current) {
      wsRef.current.close();
      wsRef.current = null;
    }
    
    setConnectionStatus('disconnected');
  };

  // 캡처 시작
  const startCapture = () => {
    setIsCapturing(true);
    connectWebSocket();
    
    if (wsRef.current?.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify({ command: 'start_capture' }));
    }
  };

  // 캡처 중지
  const stopCapture = () => {
    setIsCapturing(false);
    
    if (wsRef.current?.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify({ command: 'stop_capture' }));
    }
    
    disconnectWebSocket();
  };

  // 초기화
  const clearPackets = () => {
    setPackets([]);
    setSelectedPacket(null);
    setAlerts([]);
    setStats({ total: 0, tcp: 0, udp: 0, icmp: 0, other: 0 });
    setDetectionStats({ portScan: 0, synFlood: 0, largePacket: 0, suspicious: 0 });
    
    // 위협 카운트 초기화
    threatCountsRef.current = {
      portScan: 0,
      synFlood: 0,
      largePacket: 0,
      suspicious: 0
    };
    
    if (wsRef.current?.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify({ command: 'clear' }));
    }
  };

  // 내보내기
  const exportPackets = () => {
    const data = JSON.stringify({ packets, alerts }, null, 2);
    const blob = new Blob([data], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `packets_${Date.now()}.json`;
    a.click();
  };

  // 필터링
  const filteredPackets = packets.filter(p => {
    if (!filter) return true;
    const searchLower = filter.toLowerCase();
    return (
      p.protocol.toLowerCase().includes(searchLower) ||
      p.srcIP.includes(searchLower) ||
      p.dstIP.includes(searchLower) ||
      p.info.toLowerCase().includes(searchLower)
    );
  });

  // 프로토콜 색상
  const getProtocolColor = (protocol) => {
    const colors = {
      'TCP': 'bg-blue-100 text-blue-800',
      'UDP': 'bg-green-100 text-green-800',
      'ICMP': 'bg-yellow-100 text-yellow-800',
      'HTTP': 'bg-purple-100 text-purple-800',
      'DNS': 'bg-pink-100 text-pink-800',
      'ARP': 'bg-orange-100 text-orange-800'
    };
    return colors[protocol] || 'bg-gray-100 text-gray-800';
  };

  // 위협 레벨 색상
  const getSeverityColor = (severity) => {
    const severityLower = severity?.toLowerCase() || 'medium';
    const colors = {
      'critical': 'bg-red-100 border-red-500 text-red-800',
      'high': 'bg-orange-100 border-orange-500 text-orange-800',
      'medium': 'bg-yellow-100 border-yellow-500 text-yellow-800',
      'low': 'bg-blue-100 border-blue-500 text-blue-800'
    };
    return colors[severityLower] || 'bg-gray-100 border-gray-500 text-gray-800';
  };

  // 연결 상태 색상
  const getConnectionColor = () => {
    const colors = {
      'connected': 'bg-green-500',
      'connecting': 'bg-yellow-500',
      'disconnected': 'bg-gray-500',
      'error': 'bg-red-500'
    };
    return colors[connectionStatus] || 'bg-gray-500';
  };

  // 컴포넌트 언마운트 시 정리
  useEffect(() => {
    return () => {
      disconnectWebSocket();
    };
  }, []);

  return (
    <div className="w-full h-screen bg-gray-50 flex flex-col">
      {/* 헤더 */}
      <div className="bg-gradient-to-r from-blue-600 to-blue-700 text-white p-4 shadow-lg">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <Shield className="w-8 h-8" />
            <div>
              <h1 className="text-2xl font-bold">패킷 분석기 + IDS</h1>
              <p className="text-sm text-blue-100">Network Packet Analyzer with Intrusion Detection</p>
            </div>
          </div>
          <div className="flex items-center gap-3">
            {/* 연결 상태 */}
            <div className="flex items-center gap-2 bg-white bg-opacity-20 px-3 py-2 rounded-lg">
              <div className={`w-3 h-3 rounded-full ${getConnectionColor()} ${connectionStatus === 'connecting' ? 'animate-pulse' : ''}`}></div>
              <span className="text-sm font-medium">
                {connectionStatus === 'connected' && '연결됨'}
                {connectionStatus === 'connecting' && '연결 중...'}
                {connectionStatus === 'disconnected' && '연결 안 됨'}
                {connectionStatus === 'error' && '연결 오류'}
              </span>
            </div>
            
            <div className="flex gap-2">
              {!isCapturing ? (
                <button
                  onClick={startCapture}
                  className="flex items-center gap-2 bg-green-500 hover:bg-green-600 px-4 py-2 rounded-lg font-semibold transition-colors"
                >
                  <Play className="w-5 h-5" />
                  캡처 시작
                </button>
              ) : (
                <button
                  onClick={stopCapture}
                  className="flex items-center gap-2 bg-red-500 hover:bg-red-600 px-4 py-2 rounded-lg font-semibold transition-colors"
                >
                  <Square className="w-5 h-5" />
                  캡처 중지
                </button>
              )}
              <button
                onClick={clearPackets}
                className="bg-gray-500 hover:bg-gray-600 px-4 py-2 rounded-lg font-semibold transition-colors"
              >
                초기화
              </button>
              <button
                onClick={exportPackets}
                className="flex items-center gap-2 bg-blue-500 hover:bg-blue-600 px-4 py-2 rounded-lg font-semibold transition-colors"
              >
                <Download className="w-5 h-5" />
                내보내기
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* 통계 */}
      <div className="bg-white border-b p-4">
        {/* 메인 통계 - 한 줄로 */}
        <div className="grid grid-cols-5 gap-6 mb-4">
          <div className="text-center">
            <div className="text-3xl font-bold text-gray-800">{stats.total}</div>
            <div className="text-sm text-gray-600 mt-1">전체 패킷</div>
          </div>
          <div className="text-center">
            <div className="text-3xl font-bold text-blue-600">{stats.tcp}</div>
            <div className="text-sm text-gray-600 mt-1">TCP</div>
          </div>
          <div className="text-center">
            <div className="text-3xl font-bold text-green-600">{stats.udp}</div>
            <div className="text-sm text-gray-600 mt-1">UDP</div>
          </div>
          <div className="text-center">
            <div className="text-3xl font-bold text-yellow-600">{stats.icmp}</div>
            <div className="text-sm text-gray-600 mt-1">ICMP</div>
          </div>
          <div className="text-center">
            <div className="text-3xl font-bold text-red-600">{alerts.length}</div>
            <div className="text-sm text-gray-600 mt-1">탐지된 위협</div>
          </div>
        </div>
        
        {/* 위협 상세 통계 */}
        <div className="grid grid-cols-4 gap-2">
          <div className="bg-red-50 rounded p-2 text-center border border-red-200">
            <div className="text-lg font-bold text-red-700">{detectionStats.synFlood}</div>
            <div className="text-xs text-red-600">SYN Flood</div>
          </div>
          <div className="bg-orange-50 rounded p-2 text-center border border-orange-200">
            <div className="text-lg font-bold text-orange-700">{detectionStats.portScan}</div>
            <div className="text-xs text-orange-600">포트 스캔</div>
          </div>
          <div className="bg-yellow-50 rounded p-2 text-center border border-yellow-200">
            <div className="text-lg font-bold text-yellow-700">{detectionStats.largePacket}</div>
            <div className="text-xs text-yellow-600">대용량 패킷</div>
          </div>
          <div className="bg-purple-50 rounded p-2 text-center border border-purple-200">
            <div className="text-lg font-bold text-purple-700">{detectionStats.suspicious}</div>
            <div className="text-xs text-purple-600">의심 플래그</div>
          </div>
        </div>
      </div>

      {/* 보안 알림 */}
      {alerts.length > 0 && (
        <div className="bg-red-50 border-b border-red-200 p-3 overflow-y-auto" style={{ maxHeight: '200px' }}>
          <div className="flex items-center gap-2 mb-2 sticky top-0 bg-red-50 pb-2">
            <AlertTriangle className="w-5 h-5 text-red-600" />
            <span className="font-semibold text-red-800">최근 보안 알림 ({alerts.length}개)</span>
          </div>
          <div className="space-y-1">
            {alerts.map(alert => (
              <div key={alert.id} className={`text-sm p-2 rounded border-l-4 ${getSeverityColor(alert.severity)}`}>
                <div className="flex justify-between items-start">
                  <span className="text-xs px-2 py-1 bg-white rounded font-mono">{alert.type}</span>
                  <span className="text-xs text-gray-500">
                    {new Date(alert.timestamp).toLocaleTimeString()}
                  </span>
                </div>
                <div className="mt-1 font-medium">{alert.message}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 필터 */}
      <div className="bg-white border-b p-3">
        <div className="flex items-center gap-2">
          <Filter className="w-5 h-5 text-gray-500" />
          <input
            type="text"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="프로토콜, IP 주소로 필터링..."
            className="flex-1 px-3 py-2 border rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500"
          />
          {filter && (
            <button
              onClick={() => setFilter('')}
              className="text-gray-500 hover:text-gray-700"
            >
              ✕
            </button>
          )}
        </div>
      </div>

      {/* 메인 컨텐츠 */}
      <div className="flex-1 flex overflow-hidden">
        {/* 패킷 리스트 */}
        <div className="flex-1 overflow-auto bg-white border-r">
          <table className="w-full">
            <thead className="bg-gray-100 sticky top-0">
              <tr>
                <th className="px-2 py-2 text-left text-xs font-semibold text-gray-700">⚠️</th>
                <th className="px-4 py-2 text-left text-xs font-semibold text-gray-700">시간</th>
                <th className="px-4 py-2 text-left text-xs font-semibold text-gray-700">프로토콜</th>
                <th className="px-4 py-2 text-left text-xs font-semibold text-gray-700">출발지</th>
                <th className="px-4 py-2 text-left text-xs font-semibold text-gray-700">목적지</th>
                <th className="px-4 py-2 text-left text-xs font-semibold text-gray-700">길이</th>
                <th className="px-4 py-2 text-left text-xs font-semibold text-gray-700">플래그</th>
                <th className="px-4 py-2 text-left text-xs font-semibold text-gray-700">정보</th>
              </tr>
            </thead>
            <tbody>
              {filteredPackets.map((packet) => (
                <tr
                  key={packet.id}
                  onClick={() => setSelectedPacket(packet)}
                  className={`cursor-pointer border-b transition-colors ${
                    packet.hasAnomalies ? 'bg-red-50 hover:bg-red-100' : 'hover:bg-blue-50'
                  } ${selectedPacket?.id === packet.id ? 'bg-blue-100' : ''}`}
                >
                  <td className="px-2 py-2 text-center">
                    {packet.hasAnomalies && <AlertTriangle className="w-4 h-4 text-red-600" />}
                  </td>
                  <td className="px-4 py-2 text-sm text-gray-700">{packet.timestamp}</td>
                  <td className="px-4 py-2">
                    <span className={`px-2 py-1 rounded text-xs font-semibold ${getProtocolColor(packet.protocol)}`}>
                      {packet.protocol}
                    </span>
                  </td>
                  <td className="px-4 py-2 text-sm font-mono text-gray-700">{packet.srcIP}:{packet.srcPort}</td>
                  <td className="px-4 py-2 text-sm font-mono text-gray-700">{packet.dstIP}:{packet.dstPort}</td>
                  <td className="px-4 py-2 text-sm text-gray-700">{packet.length}</td>
                  <td className="px-4 py-2 text-xs font-mono text-gray-600">{packet.flags}</td>
                  <td className="px-4 py-2 text-sm text-gray-600">{packet.info}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {filteredPackets.length === 0 && (
            <div className="text-center py-12 text-gray-500">
              <Activity className="w-12 h-12 mx-auto mb-3 opacity-50" />
              <p>캡처된 패킷이 없습니다</p>
              <p className="text-sm mt-1">캡처 시작 버튼을 눌러주세요</p>
              {connectionStatus === 'disconnected' && (
                <p className="text-sm mt-2 text-red-600">⚠️ 백엔드가 실행중인지 확인하세요</p>
              )}
            </div>
          )}
        </div>

        {/* 패킷 상세 정보 */}
        <div className="w-1/3 bg-gray-50 overflow-auto p-4">
          {selectedPacket ? (
            <div>
              <h3 className="text-lg font-bold mb-4 text-gray-800 flex items-center gap-2">
                패킷 상세 정보
                {selectedPacket.hasAnomalies && (
                  <span className="text-red-600 text-sm flex items-center gap-1">
                    <AlertTriangle className="w-4 h-4" />
                    이상 감지
                  </span>
                )}
              </h3>
              
              <div className="bg-white rounded-lg p-4 mb-4 shadow-sm">
                <h4 className="font-semibold text-gray-700 mb-2">기본 정보</h4>
                <div className="space-y-2 text-sm">
                  <div className="flex justify-between">
                    <span className="text-gray-600">프로토콜:</span>
                    <span className="font-mono font-semibold">{selectedPacket.protocol}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-gray-600">시간:</span>
                    <span className="font-mono">{selectedPacket.timestamp}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-gray-600">길이:</span>
                    <span className="font-mono">{selectedPacket.length} bytes</span>
                  </div>
                  {selectedPacket.flags && (
                    <div className="flex justify-between">
                      <span className="text-gray-600">TCP 플래그:</span>
                      <span className="font-mono font-semibold text-blue-600">{selectedPacket.flags}</span>
                    </div>
                  )}
                </div>
              </div>

              <div className="bg-white rounded-lg p-4 mb-4 shadow-sm">
                <h4 className="font-semibold text-gray-700 mb-2">네트워크 정보</h4>
                <div className="space-y-2 text-sm">
                  <div>
                    <span className="text-gray-600">출발지 IP:</span>
                    <div className="font-mono text-blue-600">{selectedPacket.srcIP}</div>
                  </div>
                  <div>
                    <span className="text-gray-600">출발지 포트:</span>
                    <div className="font-mono">{selectedPacket.srcPort}</div>
                  </div>
                  <div>
                    <span className="text-gray-600">목적지 IP:</span>
                    <div className="font-mono text-blue-600">{selectedPacket.dstIP}</div>
                  </div>
                  <div>
                    <span className="text-gray-600">목적지 포트:</span>
                    <div className="font-mono">{selectedPacket.dstPort}</div>
                  </div>
                </div>
              </div>

              <div className="bg-white rounded-lg p-4 shadow-sm">
                <h4 className="font-semibold text-gray-700 mb-2">Raw Data (Hex)</h4>
                <div className="font-mono text-xs bg-gray-900 text-green-400 p-3 rounded overflow-x-auto max-h-40">
                  {selectedPacket.rawData || 'No raw data available'}
                </div>
              </div>
            </div>
          ) : (
            <div className="text-center text-gray-500 mt-12">
              <Info className="w-12 h-12 mx-auto mb-3 opacity-50" />
              <p>패킷을 선택하면</p>
              <p className="text-sm mt-1">상세 정보가 표시됩니다</p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

export default PacketAnalyzer;
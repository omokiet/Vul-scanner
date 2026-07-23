import { useState } from 'react';
import axios from 'axios';
import { Shield, Globe, Lock, Search, Folder, ShieldAlert, Cpu, Network, FileWarning, Mail, Fingerprint, Download, UploadCloud, AlertTriangle } from 'lucide-react';
import { FaServer, FaSkullCrossbones } from 'react-icons/fa';

const API_URL = 'http://localhost:8000/api/scan';

const FindingItem = ({ text, defaultSeverity = "INFO" }) => {
  let severity = defaultSeverity;
  let cleanText = text;
  
  if (text.includes('Critical') || text.includes('cực cao') || text.includes('XST')) severity = 'CRITICAL';
  else if (text.includes('High') || text.includes('PUT') || text.includes('DELETE') || text.includes('Spoofing') || text.includes('Phishing')) severity = 'HIGH';
  else if (text.includes('Medium') || text.includes('Thiếu') || text.includes('Missing')) severity = 'MEDIUM';
  else if (text.includes('Low')) severity = 'LOW';
  
  cleanText = cleanText.replace(/\(Mức độ:.*?\)/, '').trim();

  const colors = {
    CRITICAL: 'bg-red-500/10 text-red-400 border-red-500/30',
    HIGH: 'bg-orange-500/10 text-orange-400 border-orange-500/30',
    MEDIUM: 'bg-amber-500/10 text-amber-400 border-amber-500/30',
    LOW: 'bg-blue-500/10 text-blue-400 border-blue-500/30',
    INFO: 'bg-gray-500/10 text-gray-400 border-gray-500/30'
  };

  return (
    <div className={`p-2.5 rounded-lg border text-sm flex items-start gap-3 ${colors[severity]} mb-1.5 backdrop-blur-sm`}>
      <span className={`px-2 py-0.5 rounded text-[10px] font-bold tracking-wider border bg-black/20 ${colors[severity]}`}>
        {severity}
      </span>
      <span className="mt-0.5 flex-1 leading-snug">{cleanText}</span>
    </div>
  );
};

function App() {
  const [target, setTarget] = useState('scanme.nmap.org');
  const [consent, setConsent] = useState(false);
  const [loading, setLoading] = useState(false);
  const [config, setConfig] = useState({
    port: true,
    ssl: true,
    header: true,
    cors: true,
    methods: true,
    dns: true,
    fingerprint: true,
    upload: false,
    dir: false,
    subdomain: false,
  });
  const [results, setResults] = useState({});
  const [waf, setWaf] = useState(null);
  const [error, setError] = useState('');

  const handleScan = async (e) => {
    e.preventDefault();
    if (!target) return;
    setLoading(true);
    setResults({});
    setWaf(null);
    setError('');

    const payload = { target, consent, ports: [21, 22, 23, 80, 443, 3306, 8080] };
    
    try {
      const promises = [];
      const keys = [];

      if (config.port) { promises.push(axios.post(`${API_URL}/port`, payload)); keys.push('port'); }
      if (config.ssl) { promises.push(axios.post(`${API_URL}/ssl`, payload)); keys.push('ssl'); }
      if (config.header) { promises.push(axios.post(`${API_URL}/header`, payload)); keys.push('header'); }
      if (config.dir) { promises.push(axios.post(`${API_URL}/dir`, payload)); keys.push('dir'); }
      if (config.subdomain) { promises.push(axios.post(`${API_URL}/subdomain`, payload)); keys.push('subdomain'); }
      if (config.cors) { promises.push(axios.post(`${API_URL}/cors`, payload)); keys.push('cors'); }
      if (config.methods) { promises.push(axios.post(`${API_URL}/methods`, payload)); keys.push('methods'); }
      if (config.dns) { promises.push(axios.post(`${API_URL}/dns`, payload)); keys.push('dns'); }
      if (config.fingerprint) { promises.push(axios.post(`${API_URL}/fingerprint`, payload)); keys.push('fingerprint'); }
      if (config.upload) { promises.push(axios.post(`${API_URL}/upload`, payload)); keys.push('upload'); }

      const responses = await Promise.allSettled(promises);
      const newResults = {};
      let detectedWaf = null;
      
      responses.forEach((res, idx) => {
        const key = keys[idx];
        if (res.status === 'fulfilled') {
          const respData = res.value.data;
          if (respData.waf_detected && !detectedWaf) {
            detectedWaf = respData.waf_detected;
          }
          if (respData.status === 'ok') {
            newResults[key] = respData.data;
          } else {
            newResults[key] = { error: respData.error_message || 'Unspecified Error' };
          }
        } else {
          newResults[key] = { error: res.reason.response?.data?.detail || res.reason.message };
        }
      });
      
      setWaf(detectedWaf);
      setResults(newResults);
    } catch (err) {
      setError(err.message);
    }
    setLoading(false);
  };

  const handleExport = () => {
    const reportData = { waf, results };
    const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(reportData, null, 2));
    const downloadAnchorNode = document.createElement('a');
    downloadAnchorNode.setAttribute("href", dataStr);
    downloadAnchorNode.setAttribute("download", "vul-scanner-report.json");
    document.body.appendChild(downloadAnchorNode);
    downloadAnchorNode.click();
    downloadAnchorNode.remove();
  };

  return (
    <div className="min-h-screen bg-gray-950 bg-[radial-gradient(ellipse_80%_80%_at_50%_-20%,rgba(37,99,235,0.15),rgba(255,255,255,0))] text-white font-sans p-6 selection:bg-blue-600">
      <header className="max-w-6xl mx-auto flex items-center justify-between py-6">
        <div className="flex items-center gap-3">
          <div className="bg-blue-600 p-2 rounded-xl shadow-lg shadow-blue-500/20">
            <Shield className="w-8 h-8 text-white" />
          </div>
          <h1 className="text-2xl font-bold bg-gradient-to-r from-blue-400 to-emerald-400 bg-clip-text text-transparent">VulScanner Pro</h1>
        </div>
      </header>

      <main className="max-w-6xl mx-auto grid grid-cols-1 lg:grid-cols-12 gap-8 mt-8">
        
        {/* Sidebar */}
        <div className="lg:col-span-4 space-y-6">
          <div className="p-[1px] bg-gradient-to-b from-gray-800 to-gray-900 rounded-2xl shadow-xl">
            <div className="bg-gray-900/90 backdrop-blur-xl rounded-2xl p-6 h-full">
              <h2 className="text-lg font-semibold mb-4 flex items-center gap-2">
                <Search className="w-5 h-5 text-blue-400" /> Target Configuration
              </h2>
              
              <form onSubmit={handleScan} className="space-y-5">
                <div>
                  <label className="block text-sm text-gray-400 mb-2">Domain or IP Address</label>
                  <input
                    type="text"
                    value={target}
                    onChange={(e) => setTarget(e.target.value)}
                    className="w-full bg-gray-950 border border-gray-800 rounded-xl px-4 py-3 text-sm focus:outline-none focus:ring-2 focus:ring-blue-500/50 transition-all"
                    placeholder="scanme.nmap.org"
                  />
                </div>

                <div className="space-y-3 pt-2">
                  <label className="block text-sm text-gray-400">Scan Modules</label>
                  {[
                    { key: 'port', label: 'Port Scan (Top 10)', icon: <FaServer className="text-emerald-400"/> },
                    { key: 'ssl', label: 'SSL/TLS Analysis', icon: <Lock className="text-purple-400 w-4 h-4"/> },
                    { key: 'header', label: 'Security Headers', icon: <Globe className="text-blue-400 w-4 h-4"/> },
                    { key: 'cors', label: 'CORS Misconfig', icon: <Network className="text-cyan-400 w-4 h-4"/> },
                    { key: 'methods', label: 'HTTP Methods', icon: <FileWarning className="text-orange-400 w-4 h-4"/> },
                    { key: 'dns', label: 'DNS & Email Sec', icon: <Mail className="text-indigo-400 w-4 h-4"/> },
                    { key: 'fingerprint', label: 'CMS Fingerprint', icon: <Fingerprint className="text-teal-400 w-4 h-4"/> },
                    { key: 'upload', label: 'File Upload Vulnerability', icon: <UploadCloud className="text-red-400 w-4 h-4"/> },
                    { key: 'dir', label: 'Directory Fuzzing', icon: <Folder className="text-amber-400 w-4 h-4"/> },
                    { key: 'subdomain', label: 'Subdomain Enum', icon: <Cpu className="text-rose-400 w-4 h-4"/> },
                  ].map((item) => (
                    <label key={item.key} className="flex items-center p-3 rounded-xl border border-gray-800/50 bg-gray-950/50 hover:bg-gray-800 transition-colors cursor-pointer group">
                      <div className="w-6 flex justify-center">{item.icon}</div>
                      <span className="flex-1 ml-3 text-sm text-gray-300 group-hover:text-white transition-colors">{item.label}</span>
                      <input 
                        type="checkbox"
                        checked={config[item.key]}
                        onChange={(e) => setConfig({...config, [item.key]: e.target.checked})}
                        className="w-4 h-4 rounded bg-gray-800 border-gray-700 text-blue-500 focus:ring-blue-500 focus:ring-offset-gray-900"
                      />
                    </label>
                  ))}
                </div>

                <div className="pt-2">
                  <label className="flex items-start gap-2.5 cursor-pointer">
                    <input 
                      type="checkbox" 
                      checked={consent}
                      onChange={(e) => setConsent(e.target.checked)}
                      className="mt-1 w-4 h-4 rounded bg-gray-800 border-gray-700 text-red-500 focus:ring-red-500"
                    />
                    <span className="text-xs text-gray-400 leading-tight">
                      Tôi xác nhận có quyền quét và tự chịu trách nhiệm về mặt pháp lý đối với mục tiêu này.
                    </span>
                  </label>
                </div>

                <button 
                  disabled={loading}
                  className="w-full relative group overflow-hidden rounded-xl p-[1px] mt-4"
                >
                  <span className="absolute inset-0 bg-gradient-to-r from-blue-600 to-emerald-600 rounded-xl opacity-70 group-hover:opacity-100 transition-opacity duration-300"></span>
                  <div className="relative bg-gray-900/80 backdrop-blur-sm px-4 py-3 rounded-xl flex items-center justify-center gap-2 group-hover:bg-transparent transition-colors duration-300">
                    {loading ? (
                      <div className="w-5 h-5 border-2 border-white/30 border-t-white rounded-full animate-spin"></div>
                    ) : (
                      <>
                        <ShieldAlert className="w-5 h-5 text-white" />
                        <span className="font-semibold text-white tracking-wide">LAUNCH SCAN</span>
                      </>
                    )}
                  </div>
                </button>
              </form>
            </div>
          </div>
        </div>

        {/* Results Area */}
        <div className="lg:col-span-8 space-y-6">
          {waf && (
            <div className="p-4 bg-amber-500/10 border border-amber-500/30 rounded-xl text-amber-300 flex items-center gap-3">
              <AlertTriangle className="w-5 h-5 flex-shrink-0" />
              <div>
                <h4 className="font-semibold text-sm">Phát hiện WAF / Firewall: {waf}</h4>
                <p className="text-xs opacity-80">Kết quả quét có thể bị chênh lệch do firewall chặn bớt payload.</p>
              </div>
            </div>
          )}

          {Object.keys(results).length > 0 && (
            <div className="flex justify-end">
              <button 
                onClick={handleExport}
                className="bg-gray-800 hover:bg-gray-700 text-sm px-4 py-2 rounded-lg border border-gray-700 transition-colors flex items-center gap-2 text-gray-300"
              >
                <Download className="w-4 h-4" /> Xuất Report (JSON)
              </button>
            </div>
          )}

          {!loading && Object.keys(results).length === 0 && (
            <div className="h-full min-h-[400px] border border-gray-800/50 border-dashed rounded-2xl flex flex-col items-center justify-center text-gray-500">
              <Cpu className="w-16 h-16 mb-4 opacity-20" />
              <p>Ready to scan. Configure target and modules.</p>
            </div>
          )}

          {error && (
            <div className="p-4 bg-red-500/10 border border-red-500/20 rounded-xl text-red-400 flex items-start gap-3">
              <FaSkullCrossbones className="w-5 h-5 mt-0.5" />
              <div>
                <h3 className="font-semibold">Scan Error</h3>
                <p className="text-sm opacity-80">{error}</p>
              </div>
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            {/* Upload Scan Results */}
            {results.upload && (
              <div className="md:col-span-2 bg-gray-900/50 border border-gray-800 rounded-2xl p-5 hover:border-gray-700 transition-colors">
                <h3 className="text-red-400 font-medium flex items-center gap-2 mb-4">
                  <UploadCloud /> File Upload Vulnerability
                </h3>
                {results.upload.error ? (
                  <p className="text-red-400 text-sm">{results.upload.error}</p>
                ) : (
                  <div className="space-y-3">
                    {results.upload.status === "Vulnerable" ? (
                      results.upload.vulnerabilities?.map((v, i) => (
                        <div key={i} className="p-3 bg-red-500/10 border border-red-500/20 rounded-xl space-y-1">
                          <div className="flex justify-between items-center">
                            <span className="font-bold text-red-400 text-sm">{v.vulnerability} [{v.severity}]</span>
                            <span className="text-xs text-gray-400">{v.endpoint}</span>
                          </div>
                          <p className="text-xs text-gray-300">{v.description}</p>
                          <p className="text-xs text-emerald-400 pt-1">Fix: {v.remediation}</p>
                        </div>
                      ))
                    ) : (
                      <p className="text-emerald-400 text-sm flex items-center gap-2"><span className="w-1.5 h-1.5 rounded-full bg-emerald-500"></span>{results.upload.message || "An toàn"}</p>
                    )}
                  </div>
                )}
              </div>
            )}

            {/* Port Results */}
            {results.port && (
              <div className="bg-gray-900/50 border border-gray-800 rounded-2xl p-5 hover:border-gray-700 transition-colors">
                <h3 className="text-emerald-400 font-medium flex items-center gap-2 mb-4">
                  <FaServer /> Port Scan Results
                </h3>
                {results.port.error ? (
                  <p className="text-red-400 text-sm">{results.port.error}</p>
                ) : (
                  <div className="space-y-3">
                    <p className="text-sm text-gray-400">Target IP: {results.port.ip}</p>
                    <div className="flex flex-wrap gap-2">
                      {results.port.open_ports?.map(p => (
                        <span key={p} className="px-3 py-1 bg-emerald-500/10 text-emerald-400 text-xs rounded-full border border-emerald-500/20">
                          {p} OPEN
                        </span>
                      ))}
                      {results.port.open_ports?.length === 0 && (
                        <span className="text-sm text-gray-500">No open ports found.</span>
                      )}
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* SSL Results */}
            {results.ssl && (
              <div className="bg-gray-900/50 border border-gray-800 rounded-2xl p-5 hover:border-gray-700 transition-colors">
                <h3 className="text-purple-400 font-medium flex items-center gap-2 mb-4">
                  <Lock /> SSL/TLS Analysis
                </h3>
                {results.ssl.error ? (
                  <p className="text-red-400 text-sm">{results.ssl.error}</p>
                ) : (
                  <div className="space-y-3 text-sm">
                    <div className="flex justify-between border-b border-gray-800 pb-2">
                      <span className="text-gray-400">Protocol</span>
                      <span className="text-gray-200">{results.ssl.protocol}</span>
                    </div>
                    <div className="flex justify-between border-b border-gray-800 pb-2">
                      <span className="text-gray-400">Issuer</span>
                      <span className="text-gray-200 truncate ml-4 max-w-[200px]">{results.ssl.issuer}</span>
                    </div>
                    <div className="flex justify-between border-b border-gray-800 pb-2">
                      <span className="text-gray-400">Expires</span>
                      <span className="text-gray-200">{results.ssl.days_left} days left</span>
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* Header Results */}
            {results.header && (
              <div className="md:col-span-2 bg-gray-900/50 border border-gray-800 rounded-2xl p-5 hover:border-gray-700 transition-colors">
                <h3 className="text-blue-400 font-medium flex items-center gap-2 mb-4">
                  <Globe /> Security Headers
                </h3>
                {results.header.error ? (
                  <p className="text-red-400 text-sm">{results.header.error}</p>
                ) : (
                  <div className="grid grid-cols-2 gap-4">
                    <div>
                      <h4 className="text-xs text-gray-500 uppercase tracking-wider mb-2">Present ({results.header.present_headers?.length})</h4>
                      <ul className="space-y-1">
                        {results.header.present_headers?.map(h => (
                          <li key={h} className="text-sm text-emerald-400 flex items-center gap-2"><span className="w-1.5 h-1.5 rounded-full bg-emerald-500"></span>{h}</li>
                        ))}
                      </ul>
                    </div>
                    <div>
                      <h4 className="text-xs text-gray-500 uppercase tracking-wider mb-2">Missing ({results.header.missing_headers?.length})</h4>
                      <div className="space-y-1">
                        {results.header.missing_headers?.map(h => (
                          <FindingItem key={h} text={`Missing Header: ${h}`} defaultSeverity="MEDIUM" />
                        ))}
                      </div>
                    </div>
                  </div>
                )}
              </div>
            )}
            
            {/* Fingerprint Results */}
            {results.fingerprint && (
              <div className="bg-gray-900/50 border border-gray-800 rounded-2xl p-5 hover:border-gray-700 transition-colors">
                <h3 className="text-teal-400 font-medium flex items-center gap-2 mb-4">
                  <Fingerprint /> Tech Fingerprint
                </h3>
                {results.fingerprint.error ? (
                  <p className="text-red-400 text-sm">{results.fingerprint.error}</p>
                ) : (
                  <div className="space-y-3">
                    <p className="text-sm text-gray-400 flex justify-between"><span>Web Server:</span> <span className="text-gray-200">{results.fingerprint.server_header || 'Unknown'}</span></p>
                    <div className="mt-2">
                      <span className="text-xs text-gray-500 uppercase tracking-wider block mb-2">Detected Tech:</span>
                      <div className="flex flex-wrap gap-2">
                        {results.fingerprint.technologies?.map((t, i) => (
                          <span key={i} className="px-2 py-1 bg-teal-500/10 border border-teal-500/20 text-teal-400 text-xs rounded">{t}</span>
                        ))}
                        {results.fingerprint.technologies?.length === 0 && <span className="text-gray-500 text-sm">No specific frameworks detected.</span>}
                      </div>
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* DNS Results */}
            {results.dns && (
              <div className="bg-gray-900/50 border border-gray-800 rounded-2xl p-5 hover:border-gray-700 transition-colors">
                <h3 className="text-indigo-400 font-medium flex items-center gap-2 mb-4">
                  <Mail /> DNS & Email Security
                </h3>
                {results.dns.error ? (
                  <p className="text-red-400 text-sm">{results.dns.error}</p>
                ) : (
                  <div className="space-y-3">
                    <p className="text-sm text-gray-400">SPF Record: <span className="text-gray-300 break-all">{results.dns.spf_record || 'Missing'}</span></p>
                    <p className="text-sm text-gray-400">DMARC Record: <span className="text-gray-300 break-all">{results.dns.dmarc_record || 'Missing'}</span></p>
                    {results.dns.vulnerabilities?.length > 0 ? (
                      <div className="mt-2 space-y-1">
                        {results.dns.vulnerabilities.map((v, i) => (
                          <FindingItem key={i} text={v} />
                        ))}
                      </div>
                    ) : (
                      <p className="text-emerald-400 text-sm mt-2 flex items-center gap-2"><span className="w-1.5 h-1.5 rounded-full bg-emerald-500"></span>Email Protection Active</p>
                    )}
                  </div>
                )}
              </div>
            )}
            
            {/* CORS Results */}
            {results.cors && (
              <div className="bg-gray-900/50 border border-gray-800 rounded-2xl p-5 hover:border-gray-700 transition-colors">
                <h3 className="text-cyan-400 font-medium flex items-center gap-2 mb-4">
                  <Network /> CORS Configuration
                </h3>
                {results.cors.error ? (
                  <p className="text-red-400 text-sm">{results.cors.error}</p>
                ) : (
                  <div className="space-y-3">
                    <p className="text-sm text-gray-400 flex justify-between"><span>Allow-Origin:</span> <span className="text-gray-200">{results.cors.acao_header || 'Not Set'}</span></p>
                    <p className="text-sm text-gray-400 flex justify-between"><span>Allow-Credentials:</span> <span className="text-gray-200">{results.cors.acac_header || 'Not Set'}</span></p>
                    {results.cors.vulnerable ? (
                      <div className="mt-2 space-y-1">
                        {results.cors.details?.map((v, i) => (
                          <FindingItem key={i} text={v} />
                        ))}
                      </div>
                    ) : (
                      <p className="text-emerald-400 text-sm mt-2 flex items-center gap-2"><span className="w-1.5 h-1.5 rounded-full bg-emerald-500"></span>CORS Config OK</p>
                    )}
                  </div>
                )}
              </div>
            )}

            {/* Methods Results */}
            {results.methods && (
              <div className="bg-gray-900/50 border border-gray-800 rounded-2xl p-5 hover:border-gray-700 transition-colors">
                <h3 className="text-orange-400 font-medium flex items-center gap-2 mb-4">
                  <FileWarning /> HTTP Methods
                </h3>
                {results.methods.error ? (
                  <p className="text-red-400 text-sm">{results.methods.error}</p>
                ) : (
                  <div className="space-y-3">
                    <p className="text-sm text-gray-400">Allowed: <span className="text-gray-300 break-all">{results.methods.allowed_methods_header || 'Unknown'}</span></p>
                    {results.methods.is_vulnerable ? (
                      <div className="mt-2 space-y-1">
                        {results.methods.dangerous_methods?.map((m, i) => (
                          <FindingItem key={i} text={`Dangerous Method: ${m}`} />
                        ))}
                      </div>
                    ) : (
                      <p className="text-emerald-400 text-sm mt-2 flex items-center gap-2"><span className="w-1.5 h-1.5 rounded-full bg-emerald-500"></span>No dangerous methods detected</p>
                    )}
                  </div>
                )}
              </div>
            )}
            
            {/* Dir Results */}
            {results.dir && (
              <div className="md:col-span-2 bg-gray-900/50 border border-gray-800 rounded-2xl p-5 hover:border-gray-700 transition-colors">
                <h3 className="text-amber-400 font-medium flex items-center gap-2 mb-4">
                  <Folder /> Exposed Directories
                </h3>
                {results.dir.error ? (
                  <p className="text-red-400 text-sm">{results.dir.error}</p>
                ) : (
                  <div className="flex flex-col gap-2">
                    {results.dir.directories?.map(d => (
                      <FindingItem key={d.path} text={`Exposed Directory: ${d.path} (${d.status})`} defaultSeverity="MEDIUM" />
                    ))}
                    {results.dir.directories?.length === 0 && (
                      <span className="text-sm text-gray-500">No exposed directories found.</span>
                    )}
                  </div>
                )}
              </div>
            )}
            
            {/* Subdomain Results */}
            {results.subdomain && (
              <div className="md:col-span-2 bg-gray-900/50 border border-gray-800 rounded-2xl p-5 hover:border-gray-700 transition-colors">
                <h3 className="text-rose-400 font-medium flex items-center gap-2 mb-4">
                  <Cpu /> Discovered Subdomains
                </h3>
                {results.subdomain.error ? (
                  <p className="text-red-400 text-sm">{results.subdomain.error}</p>
                ) : (
                  <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 gap-2">
                    {results.subdomain.subdomains?.slice(0, 20).map(s => (
                      <div key={s} className="px-2 py-1.5 bg-gray-800/50 border border-gray-700/50 text-gray-300 text-xs rounded truncate" title={s}>
                        {s}
                      </div>
                    ))}
                    {results.subdomain.subdomains?.length > 20 && (
                      <div className="px-2 py-1.5 bg-gray-800/20 border border-gray-700/30 text-gray-500 text-xs rounded text-center">
                        + {results.subdomain.subdomains.length - 20} more
                      </div>
                    )}
                    {results.subdomain.subdomains?.length === 0 && (
                      <span className="text-sm text-gray-500">No subdomains discovered.</span>
                    )}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      </main>
    </div>
  );
}

export default App;

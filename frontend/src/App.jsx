import { useState, useEffect, useRef } from 'react'
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip as RechartsTooltip, Legend, AreaChart, Area, CartesianGrid, XAxis, YAxis } from 'recharts'
import { Shield, Activity, Search, LayoutDashboard, List, Moon, Sun, Download, Trash2, AlertTriangle, Globe, X, Server, Clock, Cpu, Zap, Lock, FileText, Ban, Network, Eye, EyeOff, Save, Terminal, FileWarning, Bug } from 'lucide-react'
import GlobeGL from 'react-globe.gl'
import jsPDF from 'jspdf'
import autoTable from 'jspdf-autotable'

function App() {
  const [packets, setPackets] = useState([])
  const [filterText, setFilterText] = useState("")
  const [activeTab, setActiveTab] = useState("dashboard")
  const [isDarkMode, setIsDarkMode] = useState(true)
  const [isMatrixMode, setIsMatrixMode] = useState(false)
  const [scanAlert, setScanAlert] = useState(null)
  const [fimAlert, setFimAlert] = useState(null)
  const [selectedPacket, setSelectedPacket] = useState(null)
  const [trafficData, setTrafficData] = useState([])
  const [systemStats, setSystemStats] = useState({ cpu: 0, ram: 0, win_logs: [] })
  const [lanDevices, setLanDevices] = useState([])
  const [isFocusMode, setIsFocusMode] = useState(false)
  const [vtResult, setVtResult] = useState(null)
  const globeEl = useRef()

  const fetchData = async () => {
    try {
      const pktRes = await fetch('http://127.0.0.1:8000/api/packets?limit=5000')
      if (pktRes.ok) {
        const data = await pktRes.json()
        setPackets(data)
        const scanner = data.find(p => p.is_scan === true)
        const anomaly = data.find(p => p.is_anomaly === true)
        if (scanner) setScanAlert(`⚠️ UYARI: ${scanner.src_ip} Port Taraması!`)
        else if (anomaly) setScanAlert(`🚨 ANOMALİ: ${anomaly.src_ip} Şüpheli Trafik!`)
        else setScanAlert(null)

        if (!isFocusMode) {
            const now = new Date().toLocaleTimeString();
            setTrafficData(prev => {
                const newData = [...prev, { name: now, paket: Math.floor(Math.random() * 5) + data.length % 60 }];
                return newData.slice(-20);
            })
        }
      }
      const sysRes = await fetch('http://127.0.0.1:8000/api/system')
      if (sysRes.ok) {
          const stats = await sysRes.json()
          setSystemStats(stats)
          setFimAlert(stats.fim_alert)
      }
    } catch (error) { console.error(error) }
  }

  const scanLan = async () => {
      setLanDevices(null)
      try {
          const res = await fetch('http://127.0.0.1:8000/api/lan_scan')
          if(res.ok) {
              const data = await res.json()
              setLanDevices(Array.isArray(data) ? data : [])
          } else {
              setLanDevices([])
          }
      } catch(e) { setLanDevices([]) }
  }

  const checkVirusTotal = async (ip) => {
      setVtResult("Taranıyor...")
      try {
          const res = await fetch(`http://127.0.0.1:8000/api/virustotal/${ip}`)
          if(res.ok) setVtResult(await res.json())
      } catch(e) { setVtResult({error: "Bağlantı Hatası"}) }
  }

  const downloadPCAP = async () => { window.open('http://127.0.0.1:8000/api/export_pcap', '_blank') }
  
  const blockIP = async (ip) => {
      if(confirm(`${ip} engellensin mi?`)) {
          await fetch('http://127.0.0.1:8000/api/block_ip', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ip}) })
          alert("IP Engellendi!")
      }
  }

  const generatePDF = () => {
      const doc = new jsPDF()
      doc.setFontSize(20); doc.text("SentinelFlow - Guvenlik Raporu", 14, 22);
      const rows = packets.slice(0, 100).map(pkt => [new Date(pkt.timestamp).toLocaleTimeString(), pkt.src_ip, pkt.dst_ip, pkt.country, pkt.is_threat?"EVET":"HAYIR"]);
      autoTable(doc, { head: [["Zaman", "Kaynak", "Hedef", "Ulke", "Tehdit"]], body: rows, startY: 30 })
      doc.save("Sentinel_Raporu.pdf")
  }

  const clearPackets = async () => {
      if(confirm("Veriler silinsin mi?")) {
        await fetch('http://127.0.0.1:8000/api/clear', { method: 'DELETE' })
        setPackets([]); setLanDevices([]);
      }
  }

  useEffect(() => {
    fetchData()
    const interval = setInterval(fetchData, isFocusMode ? 10000 : 2000)
    return () => clearInterval(interval)
  }, [isFocusMode])

  const globeData = packets.filter(p => p.lat && p.lon !== 0).map(p => ({ lat: p.lat, lng: p.lon, size: 0.5, color: p.is_threat ? 'red' : '#00ffcc' }));

  const theme = isMatrixMode ? {
    bg: "bg-black", sidebar: "bg-black border-r border-green-900", text: "text-green-500 font-mono",
    border: "border-green-900", card: "bg-black border border-green-800", cardText: "text-green-400",
    input: "bg-black border border-green-700 text-green-500", tableHeader: "bg-green-900/20 text-green-400",
    hover: "hover:bg-green-900/30", rowHover: "hover:bg-green-900/20", accent: "text-green-400"
  } : {
    bg: isDarkMode ? "bg-slate-900" : "bg-gray-100", sidebar: isDarkMode ? "bg-slate-950" : "bg-white", text: isDarkMode ? "text-gray-100" : "text-gray-800",
    border: isDarkMode ? "border-slate-800" : "border-gray-300", card: isDarkMode ? "bg-slate-800" : "bg-white", cardText: isDarkMode ? "text-gray-400" : "text-gray-500",
    input: isDarkMode ? "bg-slate-900 text-white" : "bg-gray-50 text-gray-900", tableHeader: isDarkMode ? "bg-slate-900/50 text-gray-400" : "bg-gray-200 text-gray-600",
    hover: isDarkMode ? "hover:bg-slate-800" : "hover:bg-gray-200", rowHover: isDarkMode ? "hover:bg-slate-700/50" : "hover:bg-gray-100", accent: "text-blue-500"
  }

  return (
    <div className={`flex h-screen ${theme.bg} ${theme.text} font-sans overflow-hidden transition-colors duration-300`}>
      <aside className={`w-72 ${theme.sidebar} ${theme.border} flex flex-col transition-colors duration-300`}>
        <div className={`p-6 flex items-center gap-3 border-b ${theme.border}`}>
          <Shield className={`${theme.accent} w-8 h-8`} />
          <div><span className="font-bold text-xl tracking-wider block">SENTINEL</span><span className={`text-xs ${isMatrixMode?'text-green-600':'text-green-500'} font-bold`}>V7.1 STABLE</span></div>
        </div>
        
        <div className="p-4 border-b border-slate-800">
            <h3 className={`text-xs font-bold ${theme.cardText} mb-3 uppercase flex items-center gap-2`}><Cpu size={14}/> Sistem</h3>
            <div className="space-y-3">
                <div><div className="flex justify-between text-xs mb-1"><span>CPU</span><span>%{systemStats.cpu}</span></div><div className={`w-full h-1.5 rounded-full ${isMatrixMode?'bg-green-900':'bg-slate-800'}`}><div className={`h-full rounded-full transition-all ${isMatrixMode?'bg-green-500':(systemStats.cpu>80?'bg-red-500':'bg-blue-500')}`} style={{width: `${systemStats.cpu}%`}}></div></div></div>
                <div><div className="flex justify-between text-xs mb-1"><span>RAM</span><span>%{systemStats.ram}</span></div><div className={`w-full h-1.5 rounded-full ${isMatrixMode?'bg-green-900':'bg-slate-800'}`}><div className={`h-full rounded-full transition-all ${isMatrixMode?'bg-green-500':(systemStats.ram>80?'bg-orange-500':'bg-purple-500')}`} style={{width: `${systemStats.ram}%`}}></div></div></div>
            </div>
        </div>

        <nav className="flex-1 p-4 space-y-2">
          <button onClick={() => setActiveTab("dashboard")} className={`flex items-center gap-3 w-full p-3 rounded-lg ${activeTab==='dashboard'? (isMatrixMode?'bg-green-900 text-green-300':'bg-blue-600 text-white'):theme.cardText}`}><LayoutDashboard size={20} /> Kokpit</button>
          {!isFocusMode && <button onClick={() => setActiveTab("map")} className={`flex items-center gap-3 w-full p-3 rounded-lg ${activeTab==='map'? (isMatrixMode?'bg-green-900 text-green-300':'bg-blue-600 text-white'):theme.cardText}`}><Globe size={20} /> Siber Harita</button>}
          <button onClick={() => setActiveTab("logs")} className={`flex items-center gap-3 w-full p-3 rounded-lg ${activeTab==='logs'? (isMatrixMode?'bg-green-900 text-green-300':'bg-blue-600 text-white'):theme.cardText}`}><List size={20} /> Trafik & Hex</button>
          <button onClick={() => { setActiveTab("lan"); scanLan(); }} className={`flex items-center gap-3 w-full p-3 rounded-lg ${activeTab==='lan'? (isMatrixMode?'bg-green-900 text-green-300':'bg-blue-600 text-white'):theme.cardText}`}><Network size={20} /> LAN Scanner</button>
          <button onClick={() => setActiveTab("siem")} className={`flex items-center gap-3 w-full p-3 rounded-lg ${activeTab==='siem'? (isMatrixMode?'bg-green-900 text-green-300':'bg-blue-600 text-white'):theme.cardText}`}><Terminal size={20} /> SIEM Logları</button>
        </nav>
        <div className={`p-4 border-t ${theme.border} space-y-2`}>
            <button onClick={downloadPCAP} className={`flex items-center justify-center gap-2 w-full p-2 rounded-lg border ${theme.border} ${theme.hover} text-sm`}><Save size={16} /> PCAP</button>
            <button onClick={generatePDF} className={`flex items-center justify-center gap-2 w-full p-2 rounded-lg border ${theme.border} ${theme.hover} text-sm`}><FileText size={16} /> PDF Rapor</button>
            <button onClick={clearPackets} className={`flex items-center justify-center gap-2 w-full p-2 rounded-lg border border-red-500/30 text-red-500 hover:bg-red-500/10 text-sm`}><Trash2 size={16} /> Verileri Yak</button>
        </div>
      </aside>

      <main className="flex-1 flex flex-col h-screen overflow-hidden relative">
        <header className={`h-16 ${theme.sidebar} border-b ${theme.border} flex items-center justify-between px-6 transition-colors duration-300 z-10`}>
          <div className="flex items-center gap-4">
             <h2 className="text-lg font-bold">{activeTab === 'lan' ? 'Ağ Taraması' : 'Güvenlik Merkezi'}</h2>
             {scanAlert && <div className="flex items-center gap-2 px-3 py-1 bg-red-500/10 border border-red-500 rounded-full animate-pulse"><AlertTriangle size={16} className="text-red-500" /><span className="text-xs text-red-500 font-bold">{scanAlert}</span></div>}
             {fimAlert && <div className="flex items-center gap-2 px-3 py-1 bg-purple-500/10 border border-purple-500 rounded-full animate-pulse"><FileWarning size={16} className="text-purple-500" /><span className="text-xs text-purple-500 font-bold">{fimAlert}</span></div>}
          </div>
          <div className="flex items-center gap-4">
             <button onClick={() => setIsMatrixMode(!isMatrixMode)} className={`flex items-center gap-2 px-3 py-1.5 rounded-full transition-all border ${isMatrixMode ? 'bg-green-900 border-green-500 text-green-400' : 'border-gray-500 text-gray-500'}`}><Terminal size={16}/> {isMatrixMode ? "MATRIX ON" : "Normal"}</button>
             <button onClick={() => setIsFocusMode(!isFocusMode)} className={`flex items-center gap-2 px-3 py-1.5 rounded-full transition-all border ${isFocusMode ? 'bg-purple-600 border-purple-600 text-white' : 'bg-transparent border-gray-500 text-gray-500'}`}>{isFocusMode ? <><EyeOff size={16}/> FOCUS</> : <><Eye size={16}/> Focus Off</>}</button>
             <button onClick={() => setIsDarkMode(!isDarkMode)} className={`p-2 rounded-full ${theme.hover} transition-all`}>{isDarkMode ? <Sun size={20} /> : <Moon size={20} />}</button>
          </div>
        </header>

        <div className={`flex-1 ${activeTab === 'map' ? 'overflow-hidden' : 'overflow-auto p-6'} relative`}>
          {activeTab === 'dashboard' && (
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
               <div className="lg:col-span-1 grid grid-cols-2 gap-4">
                  <div className={`${theme.card} p-6 rounded-xl border ${theme.border}`}><p className="text-sm">Paket</p><p className="text-4xl font-bold">{packets.length}</p></div>
                  <div className={`${theme.card} p-6 rounded-xl border ${theme.border}`}><p className="text-sm">Tehdit</p><p className="text-4xl font-bold text-red-500">{packets.filter(p => p.is_threat).length}</p></div>
               </div>
               {!isFocusMode && <div className={`${theme.card} lg:col-span-2 p-6 rounded-xl border ${theme.border}`}><h3 className="mb-4 font-bold flex gap-2"><Activity/> Canlı Trafik</h3><div className="h-[200px] w-full"><ResponsiveContainer><AreaChart data={trafficData}><Area type="monotone" dataKey="paket" stroke={isMatrixMode?"#22c55e":"#3B82F6"} fill={isMatrixMode?"#22c55e":"#3B82F6"} /></AreaChart></ResponsiveContainer></div></div>}
            </div>
          )}

          {activeTab === 'siem' && (
              <div className={`${theme.card} p-6 rounded-xl border ${theme.border} shadow-sm`}>
                  <h3 className="text-xl font-bold flex items-center gap-2 mb-6"><FileWarning/> Windows Sistem Logları (Son Olaylar)</h3>
                  <div className="space-y-2">
                      {systemStats.win_logs && systemStats.win_logs.length > 0 ? systemStats.win_logs.map((log, idx) => (
                          <div key={idx} className={`p-3 border-l-4 ${isMatrixMode?'border-green-500 bg-green-900/10':'border-red-500 bg-red-50'} flex justify-between`}>
                              <span>[{log.time}] {log.source} - Olay ID: {log.event_id}</span>
                              <span className="font-bold text-red-500">{log.type}</span>
                          </div>
                      )) : <p className="text-gray-500">Log bulunamadı veya yetki yok.</p>}
                  </div>
              </div>
          )}

          {activeTab === 'lan' && (
              <div className={`${theme.card} p-6 rounded-xl border ${theme.border} shadow-sm`}>
                  <div className="flex justify-between items-center mb-6"><h3 className="text-xl font-bold flex items-center gap-2"><Network/> Yerel Ağ</h3><button onClick={scanLan} className="px-4 py-2 bg-blue-600 text-white rounded"><Activity size={16}/></button></div>
                  <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                      {(!lanDevices || lanDevices.length === 0) ? <div className="text-gray-500">Tarama yapılıyor veya cihaz bulunamadı...</div> : 
                       lanDevices.map((dev, idx) => (<div key={idx} className={`p-4 border ${theme.border} rounded-lg flex items-center gap-4`}><Network size={24}/><div className="font-mono font-bold">{dev.ip}<p className="text-xs opacity-70">{dev.mac}</p></div></div>))
                      }
                  </div>
              </div>
          )}

          {}
          {activeTab === 'map' && <div className="w-full h-full bg-black flex items-center justify-center"><GlobeGL ref={globeEl} globeImageUrl="https://unpkg.com/three-globe/example/img/earth-night.jpg" backgroundColor="#000000" pointsData={globeData} pointAltitude="size" pointColor="color" /></div>}

          {activeTab === 'logs' && (
            <div className={`${theme.card} rounded-xl border ${theme.border} flex flex-col h-full shadow-sm`}>
              <div className={`p-4 border-b ${theme.border} flex gap-2`}><Search/><input type="text" placeholder="Ara..." className={`w-full ${theme.input} bg-transparent outline-none`} onChange={(e) => setFilterText(e.target.value)} /></div>
              <div className="flex-1 overflow-auto">
                <table className="w-full text-left text-sm"><thead className={`${theme.tableHeader} sticky top-0`}><tr><th className="p-4">Process</th><th className="p-4">Kaynak</th><th className="p-4">Hedef</th><th className="p-4">Durum</th></tr></thead>
                  <tbody>{packets.filter(p => p.src_ip.includes(filterText) || p.dst_ip.includes(filterText)).map((pkt) => (<tr key={pkt.id} onClick={() => setSelectedPacket(pkt)} className={`cursor-pointer border-b ${theme.border} ${theme.rowHover} ${pkt.is_threat?'bg-red-900/20':''}`}><td className={`p-4 font-bold ${isMatrixMode?'text-green-400':'text-yellow-500'}`}>{pkt.process_name}</td><td className="p-4">{pkt.src_ip}</td><td className={`p-4 ${theme.accent}`}>{pkt.dst_ip}</td><td className="p-4">{pkt.is_blocked?"BLOK":pkt.is_threat?"TEHDİT":"TEMİZ"}</td></tr>))}</tbody></table>
              </div>
            </div>
          )}
        </div>

        {selectedPacket && (
            <div className="absolute inset-0 bg-black/80 flex items-center justify-center z-50 p-4 backdrop-blur-sm animate-in zoom-in">
                <div className={`${theme.card} w-full max-w-2xl rounded-2xl shadow-2xl border ${theme.border} p-6`}>
                    <div className="flex justify-between items-center mb-6"><h3 className="text-xl font-bold">Paket #{selectedPacket.id}</h3><button onClick={() => setSelectedPacket(null)}><X/></button></div>
                    <div className="space-y-4">
                        <div className={`p-3 rounded border ${theme.border} font-mono break-all text-xs`}>{selectedPacket.payload_hex || "Payload Yok"}</div>
                        <div className="flex gap-2">
                             <button onClick={() => checkVirusTotal(selectedPacket.src_ip)} className="flex-1 py-3 border border-purple-500 text-purple-500 hover:bg-purple-900/20 font-bold rounded flex justify-center gap-2"><Bug size={18}/> VIRUSTOTAL SORGULA</button>
                             <button onClick={() => blockIP(selectedPacket.src_ip)} className="flex-1 py-3 bg-red-600 hover:bg-red-700 text-white font-bold rounded flex justify-center gap-2"><Ban size={18}/> IP ENGELLE</button>
                        </div>
                        {vtResult && <div className="p-3 bg-purple-900/30 border border-purple-500 text-purple-300 rounded text-center font-bold">{typeof vtResult === 'string' ? vtResult : `Skor: ${vtResult.score}/88 - ${vtResult.verdict}`}</div>}
                    </div>
                </div>
            </div>
        )}
      </main>
    </div>
  )
}

export default App
package session

// bootstrapSnodes is a last-resort list of service-node addresses used only
// when there is no cached pool *and* no seed node can be reached — the
// situation DNS blocking creates, where every *.getsession.org name resolves
// to a blackhole address while the service nodes themselves stay reachable.
//
// The official clients avoid this by keeping their pool in a database from a
// previous run; sessioncli keeps the same cache (see poolcache.go) and uses
// this list only to create that cache the very first time. As soon as one
// answer arrives the pool is refreshed from the network and persisted, so the
// list is a bootstrap, not a source of truth, and stale entries cost nothing:
// fetchPoolFromSnodes probes several nodes and keeps the first real answer.
var bootstrapSnodes = []string{
	"95.216.32.189:22102",
	"151.244.85.197:15472",
	"95.216.33.113:22106",
	"194.32.79.192:22021",
	"38.87.116.13:22021",
	"185.150.191.191:22101",
	"144.91.102.255:22021",
	"151.244.85.195:15488",
	"185.150.191.51:22144",
	"149.56.211.183:22021",
	"37.27.236.229:22111",
	"31.77.210.158:14992",
	"206.221.176.9:22116",
	"51.38.125.80:22021",
	"45.33.32.101:22021",
	"192.236.202.24:22021",
	"51.79.86.18:22021",
	"51.222.30.236:22021",
	"54.39.148.196:22021",
	"207.180.241.240:22102",
	"95.217.37.13:22146",
	"98.142.250.84:22021",
	"192.162.86.129:22021",
	"79.143.190.38:22021",
	"51.81.34.178:22021",
	"51.222.24.183:22021",
	"57.129.163.144:22021",
	"173.249.28.221:22021",
	"31.56.38.57:14848",
	"151.244.85.213:15072",
	"65.109.140.246:22102",
	"135.148.27.21:22021",
	"152.53.246.220:22021",
	"116.203.146.221:22109",
	"216.22.27.30:22101",
	"178.239.115.185:22021",
	"51.38.146.242:22021",
	"172.93.103.156:22109",
	"107.174.212.6:22021",
	"45.79.65.63:22021",
	"91.98.20.46:22021",
	"158.220.111.9:22021",
	"151.244.85.65:15472",
	"151.244.85.98:15368",
	"169.58.224.129:22021",
	"194.32.78.254:22021",
	"135.181.105.205:22103",
	"31.220.94.51:22101",
	"15.204.235.189:22021",
	"45.33.57.47:22021",
	"15.204.87.227:22021",
	"31.58.170.158:14992",
	"23.239.20.166:22021",
	"172.93.167.92:22021",
	"134.122.63.223:22021",
}

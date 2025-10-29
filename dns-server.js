const dns = require('dns');
const Web3 = require('web3');

class BlockchainDNSServer {
    constructor() {
        this.web3 = new Web3(process.env.INFURA_URL);
        this.contract = new this.web3.eth.Contract(
            require('./contracts/DNSRegistry.json').abi,
            process.env.CONTRACT_ADDRESS
        );
    }

    async resolve(domain) {
        try {
            const result = await this.contract.methods.getDomainInfo(domain).call();
            
            if (!result.isActive || !result.isVerified) {
                throw new Error('Domain not verified or inactive');
            }

            return {
                address: result.ipAddress,
                ttl: 300, // 5 minutes TTL
                verified: result.isVerified,
                securityScore: result.securityScore
            };
        } catch (error) {
            // Fallback to traditional DNS
            return new Promise((resolve, reject) => {
                dns.resolve4(domain, (err, addresses) => {
                    if (err) reject(err);
                    else resolve({ address: addresses[0], ttl: 300, verified: false });
                });
            });
        }
    }

    start(port = 53) {
        console.log(`Blockchain DNS server running on port ${port}`);
        // Note: Running on port 53 requires root privileges
        // For development, use a higher port and configure accordingly
    }
}

module.exports = BlockchainDNSServer;
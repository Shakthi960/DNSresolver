const express = require('express');
const Web3 = require('web3');
const csv = require('csv-parser');
const fs = require('fs');
const axios = require('axios');
const cors = require('cors');
const helmet = require('helmet');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;

app.use(helmet());
app.use(cors());
app.use(express.json());
app.use(express.static('public'));

// Web3 Configuration
const web3 = new Web3(process.env.INFURA_URL || 'http://localhost:8545');
const contractAddress = process.env.CONTRACT_ADDRESS;
const contractABI = require('./contracts/DNSRegistry.json').abi;
const dnsContract = new web3.eth.Contract(contractABI, contractAddress);

// Security Verification Service
class SecurityVerifier {
    constructor() {
        this.maliciousPatterns = [
            'phishing', 'malware', 'ransomware', 'trojan',
            'spam', 'suspicious', 'unverified'
        ];
    }

    async checkDomainSecurity(domain) {
        try {
            const securityScore = await this.calculateSecurityScore(domain);
            const isSafe = securityScore >= 70;
            
            return {
                domain,
                isSafe,
                securityScore,
                threats: isSafe ? [] : this.detectThreats(domain),
                timestamp: new Date().toISOString()
            };
        } catch (error) {
            console.error('Security check failed:', error);
            return {
                domain,
                isSafe: false,
                securityScore: 0,
                threats: ['Security check failed'],
                timestamp: new Date().toISOString()
            };
        }
    }

    async calculateSecurityScore(domain) {
        let score = 100;
        
        // Check for malicious patterns in domain name
        if (this.containsMaliciousPatterns(domain)) {
            score -= 40;
        }
        
        // Check SSL certificate (simplified)
        const hasSSL = await this.checkSSL(domain);
        if (!hasSSL) score -= 30;
        
        // Check domain age (simulated)
        const domainAge = this.getDomainAge(domain);
        if (domainAge < 30) score -= 10;
        
        return Math.max(0, score);
    }

    containsMaliciousPatterns(domain) {
        return this.maliciousPatterns.some(pattern => 
            domain.toLowerCase().includes(pattern)
        );
    }

    async checkSSL(domain) {
        try {
            const response = await axios.get(`https://${domain}`, {
                timeout: 5000,
                validateStatus: () => true
            });
            return response.status !== -1;
        } catch {
            return false;
        }
    }

    getDomainAge(domain) {
        // Simulated domain age calculation
        return Math.random() * 365 + 30; // 30-395 days
    }

    detectThreats(domain) {
        const threats = [];
        if (this.containsMaliciousPatterns(domain)) {
            threats.push('Contains suspicious keywords');
        }
        return threats;
    }
}

const securityVerifier = new SecurityVerifier();

// Routes
app.post('/api/register-domain', async (req, res) => {
    try {
        const { domain, ipAddress } = req.body;
        
        // Security verification
        const securityCheck = await securityVerifier.checkDomainSecurity(domain);
        
        if (!securityCheck.isSafe) {
            return res.status(400).json({
                error: 'Domain security check failed',
                threats: securityCheck.threats,
                securityScore: securityCheck.securityScore
            });
        }

        // Register on blockchain
        const accounts = await web3.eth.getAccounts();
        const result = await dnsContract.methods
            .registerDomain(domain, ipAddress)
            .send({ from: accounts[0], gas: 300000 });

        // Save to CSV
        await saveToCSV(domain, ipAddress, securityCheck.securityScore.toString());

        res.json({
            success: true,
            transactionHash: result.transactionHash,
            securityCheck
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get('/api/resolve/:domain', async (req, res) => {
    try {
        const domain = req.params.domain;
        const result = await dnsContract.methods.getDomainInfo(domain).call();
        
        res.json({
            domain: result.domainName,
            ipAddress: result.ipAddress,
            isVerified: result.isVerified,
            securityScore: result.securityScore,
            isActive: result.isActive
        });
    } catch (error) {
        res.status(404).json({ error: 'Domain not found' });
    }
});

app.get('/api/security-check/:domain', async (req, res) => {
    try {
        const securityCheck = await securityVerifier.checkDomainSecurity(req.params.domain);
        res.json(securityCheck);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// CSV Management
function saveToCSV(domain, ip, securityScore) {
    return new Promise((resolve, reject) => {
        const csvData = `${domain},${ip},${securityScore},${new Date().toISOString()}\n`;
        fs.appendFile('domains.csv', csvData, (err) => {
            if (err) reject(err);
            else resolve();
        });
    });
}

function loadDomainsFromCSV() {
    return new Promise((resolve, reject) => {
        const domains = [];
        if (!fs.existsSync('domains.csv')) {
            // Create CSV file with headers
            fs.writeFileSync('domains.csv', 'domain,ip_address,security_score,timestamp\n');
            resolve(domains);
            return;
        }

        fs.createReadStream('domains.csv')
            .pipe(csv())
            .on('data', (data) => domains.push(data))
            .on('end', () => resolve(domains))
            .on('error', reject);
    });
}

app.listen(PORT, () => {
    console.log(`Blockchain DNS Resolver running on port ${PORT}`);
});
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract DNSRegistry {
    struct DomainRecord {
        string domainName;
        string ipAddress;
        address owner;
        uint256 timestamp;
        bool isVerified;
        string securityScore;
        bool isActive;
    }
    
    mapping(string => DomainRecord) public domainRecords;
    mapping(address => string[]) public ownerDomains;
    
    address public admin;
    string[] public allDomains;
    
    event DomainRegistered(string domain, string ip, address owner);
    event DomainUpdated(string domain, string newIp);
    event DomainVerified(string domain, bool verified);
    
    modifier onlyAdmin() {
        require(msg.sender == admin, "Only admin can perform this action");
        _;
    }
    
    modifier onlyOwner(string memory _domain) {
        require(keccak256(bytes(domainRecords[_domain].owner)) == keccak256(bytes(msg.sender)), "Not domain owner");
        _;
    }
    
    constructor() {
        admin = msg.sender;
    }
    
    function registerDomain(string memory _domain, string memory _ip) public {
        require(bytes(domainRecords[_domain].domainName).length == 0, "Domain already exists");
        require(bytes(_domain).length > 0, "Domain name cannot be empty");
        require(bytes(_ip).length > 0, "IP address cannot be empty");
        
        domainRecords[_domain] = DomainRecord({
            domainName: _domain,
            ipAddress: _ip,
            owner: msg.sender,
            timestamp: block.timestamp,
            isVerified: false,
            securityScore: "0",
            isActive: true
        });
        
        ownerDomains[msg.sender].push(_domain);
        allDomains.push(_domain);
        
        emit DomainRegistered(_domain, _ip, msg.sender);
    }
    
    function updateDomainIP(string memory _domain, string memory _newIp) public onlyOwner(_domain) {
        require(domainRecords[_domain].isActive, "Domain is not active");
        domainRecords[_domain].ipAddress = _newIp;
        emit DomainUpdated(_domain, _newIp);
    }
    
    function verifyDomain(string memory _domain, bool _verified, string memory _securityScore) public onlyAdmin {
        domainRecords[_domain].isVerified = _verified;
        domainRecords[_domain].securityScore = _securityScore;
        emit DomainVerified(_domain, _verified);
    }
    
    function getDomainInfo(string memory _domain) public view returns (
        string memory domainName,
        string memory ipAddress,
        address owner,
        uint256 timestamp,
        bool isVerified,
        string memory securityScore,
        bool isActive
    ) {
        DomainRecord memory record = domainRecords[_domain];
        return (
            record.domainName,
            record.ipAddress,
            record.owner,
            record.timestamp,
            record.isVerified,
            record.securityScore,
            record.isActive
        );
    }
    
    function getAllDomains() public view returns (string[] memory) {
        return allDomains;
    }
    
    function getOwnerDomains(address _owner) public view returns (string[] memory) {
        return ownerDomains[_owner];
    }
}
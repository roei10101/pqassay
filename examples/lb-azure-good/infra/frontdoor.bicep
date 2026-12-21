param hostName string = 'www.example.com'

resource profile 'Microsoft.Cdn/profiles@2026-07-01' = {
  name: 'front'
  location: 'global'
  sku: {
    name: 'Standard_AzureFrontDoor'
  }
}

resource www 'Microsoft.Cdn/profiles/customDomains@2026-07-01' = {
  parent: profile
  name: 'www'
  properties: {
    hostName: hostName
    tlsSettings: {
      certificateType: 'ManagedCertificate'
      minimumTlsVersion: 'TLS12'
      serverTlsGroupPolicy: 'Standard'
    }
  }
}

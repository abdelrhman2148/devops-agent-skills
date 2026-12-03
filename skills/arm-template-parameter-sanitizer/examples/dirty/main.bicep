param sqlAdminPassword string = 'SuperSecret123!'

param storageAccountName string = 'stappprod001'

param unusedRegion string = 'westeurope'

var storageConn = 'DefaultEndpointsProtocol=https;AccountName=stappprod001;AccountKey=FAKESECRET_g1h2i3j4k5l6m7n8o9p0;'

resource st 'Microsoft.Storage/storageAccounts@2023-01-01' = {
  name: storageAccountName
  location: 'westeurope'
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: {
    allowBlobPublicAccess: true
    supportsHttpsTrafficOnly: false
    minimumTlsVersion: 'TLS1_0'
    publicNetworkAccess: 'Enabled'
  }
}

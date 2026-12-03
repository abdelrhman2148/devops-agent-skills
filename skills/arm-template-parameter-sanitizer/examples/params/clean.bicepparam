using 'main.bicep'

param sqlAdminPassword = az.getSecret('kv-app', 'sql-admin-password')
param storageAccountName = 'stappprod001'

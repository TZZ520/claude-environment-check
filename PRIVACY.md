# Privacy

The desktop app performs diagnostics locally. It does not include analytics or telemetry.

Network checks may send the device's public IP, TLS metadata, HTTP headers required for protocol negotiation, and coarse network location to the configured self-hosted probe or disclosed fallback providers. API keys are sent only to `api.anthropic.com`, are held in process memory for the requested check, and are excluded from reports and logs.

The probe stores session observations in memory for ten minutes by default. Operators should disable access logs containing full IP addresses or configure short retention. Local results can include IP addresses, hostnames and system configuration. Share exports retain selected structured fields and omit full IPs, local paths, hostnames and raw imported errors. Pasted errors are processed in memory.


点击「查询官方状态」后，界面直接向 status.claude.com 获取公开组件状态。请求不附带账号凭据、扫描结果或粘贴的内容。企业证书检查在本机读取已配置的公开证书文件，对指定的私钥文件仅查询元数据。

# TorLook

TorLook is a comprehensive CLI and HTTP API tool for debugging, analyzing, and finding security problems within the Tor ecosystem.

## Features

- **Circuit Analysis**: Monitor and analyze active Tor circuits
- **Guard Node Analysis**: Examine guard nodes for security issues
- **Security Assessment**: Automated security analysis with risk scoring
- **HTTP API**: RESTful API with authentication
- **Web Interface**: Browser-based interface (coming soon)
- **CLI Tools**: Command-line interface for direct analysis

## Installation

```bash
git clone https://github.com/afterdarksys/torlook.git
cd torlook
go build -o torlook
```

## Configuration

Create a configuration file at `~/.config/torlook/config.yaml` or `~/.torlook.yaml`:

```yaml
server:
  host: "127.0.0.1"
  port: 8080

tor:
  control_host: "127.0.0.1"
  control_port: 9051
  password: ""
  socks_port: 9050
  connect_timeout: 30

auth:
  api_keys:
    - "your-api-key-here"
```

### Environment Variables

You can also use environment variables with the `TORLOOK_` prefix:

```bash
export TORLOOK_SERVER_PORT=8080
export TORLOOK_TOR_CONTROL_PORT=9051
export TORLOOK_TOR_PASSWORD="your-tor-password"
export TORLOOK_AUTH_API_KEYS="key1,key2"
```

## Usage

### CLI Interface

```bash
# Show help
./torlook -h

# Analyze active circuits
./torlook analyze circuits [--verbose]

# Analyze guard nodes
./torlook analyze guards [--verbose]

# Check Tor status
./torlook analyze status

# Use custom config file
./torlook --config /path/to/config.yaml analyze circuits
```

### HTTP API Server

```bash
# Start the API server
./torlook server --host 127.0.0.1 --port 8080 --api-key "your-secure-api-key"

# Start with multiple API keys
./torlook server --api-key "key1,key2,key3"
```

The server provides the following endpoints:

- `GET /api/v1/circuits` - Get active circuits
- `GET /api/v1/guards` - Get guard nodes
- `GET /api/v1/status` - Get Tor status
- `GET /api/v1/version` - Get Tor version
- `GET /api/v1/analyze` - Comprehensive security analysis
- `GET /health` - Health check (no auth required)

### API Usage

Make requests with your API key in the `X-API-Key` header:

```bash
# With curl
curl -H "X-API-Key: your-api-key-here" http://127.0.0.1:8080/api/v1/circuits

# With the API key as query parameter
curl "http://127.0.0.1:8080/api/v1/circuits?api_key=your-api-key-here"
```

## Setting up Tor for Local Development

1. Install Tor:
   ```bash
   # macOS
   brew install tor
   
   # Ubuntu/Debian
   sudo apt-get install tor
   
   # Docker
   docker run -p 9050:9050 -p 9051:9051 --name tor-service -d osminogin/tor-simple
   ```

2. Configure Tor control port access:
   ```bash
   # Edit your tor config file (usually /etc/tor/torrc)
   echo "ControlPort 9051" >> /etc/tor/torrc
   echo "CookieAuthentication 1" >> /etc/tor/torrc
   ```

3. Start Tor:
   ```bash
   # System
   sudo systemctl restart tor
   
   # Or run manually for testing
   tor -f /path/to/torrc
   ```

## Security Considerations

This tool provides access to potentially sensitive information about your Tor usage patterns:

1. **API Security**: Always secure your API keys and avoid exposing the API server to public networks
2. **Browser Interface**: The web interface should be used on local development only
3. **Network Traffic**: Analyze only your locally running Tor instances
4. **Data Retention**: Be cautious about storing analysis results that could correlate anonymous activity

## API Response Format

All API responses follow this structure:

```json
{
  "success": true,
  "data": { ... },
  "error": "Error message (if failed)"
}
```

## Development

```bash
# Build
go build -o torlook

# Run tests
go test ./...

# Run with debugging
TORLOOK_SERVER_PORT=8080 ./torlook server --api-key "dev-key"
```

## License

GPLv3 - see LICENSE file for details

## Contributing

1. Fork and clone the repository
2. Create a feature branch
3. Make your changes
4. Add tests for new functionality
5. Submit a pull request

## Disclaimer

This tool should only be used for legitimate security research and improving personal privacy. Always respect the privacy and security of others and only analyze Tor instances and networks you have permission to access.
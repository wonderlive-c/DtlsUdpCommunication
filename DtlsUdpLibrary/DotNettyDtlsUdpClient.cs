using System;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks;

namespace DtlsUdpLibrary
{
    public class DotNettyDtlsUdpClient : IDisposable
    {
        private readonly int _localPort;
        private readonly bool _enableDtls;
        private readonly X509Certificate2? _certificate;
        private readonly DotNettyUdpTransport _udpTransport;
        private IPEndPoint? _remoteEndPoint;
        private DtlsHandler? _dtlsHandler;
        private bool _isConnected;
        private bool _isDisposed;
        private string _sessionId;

        public event EventHandler<MessageReceivedEventArgs>? MessageReceived;
        public event EventHandler<EventArgs>? Connected;
        public event EventHandler<EventArgs>? Disconnected;

        public string SessionId => _sessionId;
        public bool IsConnected => _isConnected;

        public DotNettyDtlsUdpClient(int localPort = 0, bool enableDtls = false, X509Certificate2? certificate = null)
        {
            _localPort = localPort;
            _enableDtls = enableDtls;
            _certificate = certificate;
            _isConnected = false;
            _isDisposed = false;
            _sessionId = Guid.NewGuid().ToString();
            _udpTransport = new DotNettyUdpTransport(localPort);
            _udpTransport.MessageReceived += OnMessageReceived;
            
            // 如果启用DTLS但没有提供证书，则生成自签名证书
            if (_enableDtls && _certificate == null)
            {
                _certificate = DtlsCryptoHelper.GenerateSelfSignedCertificate($"DtlsUdpClient_{_localPort}");
            }
        }

        public async Task ConnectAsync(string serverAddress, int serverPort)
        {
            if (_isDisposed)
                throw new ObjectDisposedException(nameof(DotNettyDtlsUdpClient));

            if (_isConnected)
                return;

            IPAddress[] addresses = Dns.GetHostAddresses(serverAddress);
            if (addresses.Length == 0)
                throw new ArgumentException($"无法解析地址: {serverAddress}");

            _remoteEndPoint = new IPEndPoint(addresses[0], serverPort);
            await _udpTransport.StartAsync();
            
            if (_enableDtls && _certificate != null)
            {
                _dtlsHandler = new DtlsHandler(_certificate, false);
                await SendHandshakeRequestAsync();
            }
            
            _isConnected = true;
            Connected?.Invoke(this, EventArgs.Empty);
        }

        public async Task DisconnectAsync()
        {
            if (!_isConnected || _isDisposed)
                return;

            await _udpTransport.StopAsync();
            _isConnected = false;
            _dtlsHandler?.Reset();
            Disconnected?.Invoke(this, EventArgs.Empty);
        }

        public async Task SendAsync(string message)
        {
            if (_isDisposed)
                throw new ObjectDisposedException(nameof(DotNettyDtlsUdpClient));

            if (!_isConnected)
                throw new InvalidOperationException("客户端未连接");

            await SendAsync(Encoding.UTF8.GetBytes(message));
        }

        public async Task SendAsync(byte[] data)
        {
            if (_isDisposed)
                throw new ObjectDisposedException(nameof(DotNettyDtlsUdpClient));

            if (!_isConnected)
                throw new InvalidOperationException("客户端未连接");

            byte[] sendData = data;
            
            if (_enableDtls && _dtlsHandler != null)
            {
                try
                {
                    sendData = _dtlsHandler.Encrypt(data);
                }
                catch (InvalidOperationException)
                {
                    await SendHandshakeRequestAsync();
                    return;
                }
            }
            
            await _udpTransport.SendAsync(_remoteEndPoint, sendData);
        }

        private async Task SendHandshakeRequestAsync() => 
            await _udpTransport.SendAsync(_remoteEndPoint, Encoding.UTF8.GetBytes("HELLO_DTLS"));

        private void OnMessageReceived(object? sender, UdpMessageReceivedEventArgs e)
        {
            if (_isDisposed || !_isConnected)
                return;

            byte[] data = e.Data;
            
            if (_enableDtls && _dtlsHandler != null)
            {
                byte[]? processedData = _dtlsHandler.ProcessData(data);
                if (processedData != null && processedData.Length > 0)
                {
                    string message = Encoding.UTF8.GetString(processedData);
                    if (message != "DTLS_ESTABLISHED" && !message.StartsWith("DTLS_ESTABLISHED:"))
                    {
                        MessageReceived?.Invoke(this, new MessageReceivedEventArgs(message, _sessionId));
                    }
                }
            }
            else
            {
                MessageReceived?.Invoke(this, new MessageReceivedEventArgs(Encoding.UTF8.GetString(data), _sessionId));
            }
        }

        public async void Dispose()
        {
            if (!_isDisposed)
            {
                _isDisposed = true;
                await DisconnectAsync();
                _udpTransport.Dispose();
            }
        }
    }
}
using System;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using Xunit;

namespace DtlsUdpLibrary.Tests
{
    public class DotNettyDtlsUdpServerTests
    {
        private readonly int _testPort1 = 5557;
        private readonly int _testPort2 = 5558;

        [Fact]
        public async Task SendAndReceiveMessages_NonEncryptedMode_ShouldWorkCorrectly()
        {
            bool clientConnected = false;
            bool messageReceived = false;
            byte[]? receivedData = null;
            UdpSession? receivedSession = null;
            
            using var server = new DotNettyDtlsUdpServer(_testPort1);
            using var clientTransport = new DotNettyUdpTransport(_testPort2);
            
            server.ClientConnected += (sender, e) =>
            {
                clientConnected = true;
                receivedSession = e.Session;
            };
            
            server.MessageReceived += (sender, e) =>
            {
                messageReceived = true;
                receivedData = e.Data;
            };

            await server.StartAsync();
            await clientTransport.StartAsync();
            
            byte[] testData = new byte[] { 1, 2, 3, 4, 5 };
            await clientTransport.SendAsync(new IPEndPoint(IPAddress.Loopback, _testPort1), testData);
            await Task.Delay(100);
            
            if (receivedSession != null)
            {
                await clientTransport.SendAsync(receivedSession.RemoteEndPoint, new byte[] { 6, 7, 8, 9, 10 });
                await Task.Delay(100);
            }
            
            await clientTransport.StopAsync();
            await server.StopAsync();

            Assert.True(clientConnected);
            Assert.True(messageReceived);
            Assert.NotNull(receivedData);
            Assert.Equal(testData, receivedData);
        }

        [Fact]
        public async Task FindSessionById_ShouldReturnCorrectSession()
        {
            string? sessionId = null;
            
            using var server = new DotNettyDtlsUdpServer(_testPort1);
            using var clientTransport = new DotNettyUdpTransport(_testPort2);
            
            server.ClientConnected += (sender, e) =>
            {
                sessionId = e.Session.Id;
            };

            await server.StartAsync();
            await clientTransport.StartAsync();
            
            await clientTransport.SendAsync(new IPEndPoint(IPAddress.Loopback, _testPort1), new byte[] { 1 });
            await Task.Delay(100);
            
            UdpSession? foundSession = null;
            if (sessionId != null)
            {
                foundSession = server.FindSessionById(sessionId);
            }
            
            await clientTransport.StopAsync();
            await server.StopAsync();

            Assert.NotNull(sessionId);
            Assert.NotNull(foundSession);
            Assert.Equal(sessionId, foundSession.Id);
        }

        [Fact]
        public async Task DisconnectSession_ShouldRemoveSessionCorrectly()
        {
            string? sessionId = null;
            bool clientDisconnected = false;
            
            using var server = new DotNettyDtlsUdpServer(_testPort1);
            using var clientTransport = new DotNettyUdpTransport(_testPort2);
            
            server.ClientConnected += (sender, e) =>
            {
                sessionId = e.Session.Id;
            };
            
            server.ClientDisconnected += (sender, e) =>
            {
                clientDisconnected = true;
            };

            // Act
            await server.StartAsync();
            await clientTransport.StartAsync();
            
            // 发送消息以触发连接
            await clientTransport.SendAsync(new IPEndPoint(IPAddress.Loopback, _testPort1), new byte[] { 1 });
            await Task.Delay(100);
            
            if (sessionId != null)
            {
                server.DisconnectSession(sessionId);
                await Task.Delay(100);
                
                // 验证会话已被移除
                var foundSession = server.FindSessionById(sessionId);
                Assert.Null(foundSession);
            }
            
            await clientTransport.StopAsync();
            await server.StopAsync();

            // Assert
            Assert.NotNull(sessionId);
            Assert.True(clientDisconnected, "客户端断开连接事件未触发");
        }
    }
}
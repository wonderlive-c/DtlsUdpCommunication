using Xunit;
using System.Net;
using System.Threading.Tasks;
using System.Text;
using System.Security.Cryptography.X509Certificates;
using Xunit.Abstractions;

namespace DtlsUdpLibrary.Tests
{
    public class DotNettyDtlsUdpClientTests
    {
        private readonly ITestOutputHelper _output;
        private const int TestServerPort = 3333;
        private const int TestClientPort = 4444;

        public DotNettyDtlsUdpClientTests(ITestOutputHelper output)
        {
            _output = output;
        }

        [Fact]
        public async Task MessageSendReceiveTest()
        {
            const string testMessage = "Hello from DotNetty UDP client!";
            string receivedMessage = null;
            var messageReceived = false;

            // 设置服务器和客户端
            var server = new DotNettyDtlsUdpServer(TestServerPort, false);
            server.MessageReceived += (sender, e) =>
            {
                receivedMessage = e.Message;
                messageReceived = true;
            };
            await server.StartAsync();

            var client = new DotNettyDtlsUdpClient(TestClientPort, false);
            
            try
            {
                await client.ConnectAsync("127.0.0.1", TestServerPort);
                await client.SendAsync(testMessage);
                await Task.Delay(1000);
                
                Assert.True(messageReceived);
                Assert.Equal(testMessage, receivedMessage);
            }
            finally
            {
                // 清理资源
                await client.DisconnectAsync();
                client.Dispose();
                await server.StopAsync();
            }
        }

        [Fact]
        public async Task DtlsModeTest()
        {
            // 设置DTLS加密通信测试
            var certificate = DtlsCryptoHelper.GenerateSelfSignedCertificate("TestCertificate");
            const string testMessage = "Secure message from DotNetty UDP client!";
            string receivedMessage = null;
            var messageReceived = false;

            var server = new DotNettyDtlsUdpServer(TestServerPort, true, certificate);
            server.MessageReceived += (sender, e) =>
            {
                receivedMessage = e.Message;
                messageReceived = true;
            };
            await server.StartAsync();

            var client = new DotNettyDtlsUdpClient(TestClientPort, true, certificate);
            
            try
            {
                await client.ConnectAsync("127.0.0.1", TestServerPort);
                await Task.Delay(1000);
                await client.SendAsync(testMessage);
                await Task.Delay(1000);
                
                Assert.True(messageReceived);
                Assert.Equal(testMessage, receivedMessage);
            }
            finally
            {
                // 清理资源
                await client.DisconnectAsync();
                client.Dispose();
                await server.StopAsync();
            }
        }

        /// <summary>
        /// 测试多消息发送
        /// </summary>
        [Fact]
        public async Task MultipleMessagesTest()
        {
            var receivedMessages = new System.Collections.Generic.List<string>();

            // 创建服务器
            var server = new DotNettyDtlsUdpServer(TestServerPort, false);
            server.MessageReceived += (sender, e) =>
            {
                receivedMessages.Add(e.Message);
                _output.WriteLine($"服务器接收到消息: {e.Message}");
            };
            await server.StartAsync();

            // 创建客户端
            var client = new DotNettyDtlsUdpClient(TestClientPort, false);
            
            try
            {
                // 连接到服务器
                await client.ConnectAsync("127.0.0.1", TestServerPort);

                // 发送多条消息
                for (int i = 1; i <= 5; i++)
                {
                    string message = $"Message #{i}";
                    await client.SendAsync(message);
                    _output.WriteLine($"客户端发送消息: {message}");
                }

                // 等待消息接收
                await Task.Delay(1000);

                // 验证所有消息都被接收
                Assert.Equal(5, receivedMessages.Count);
                for (int i = 1; i <= 5; i++)
                {
                    Assert.Contains($"Message #{i}", receivedMessages);
                }
            }
            finally
            {
                // 清理资源
                await client.DisconnectAsync();
                client.Dispose();
                await server.StopAsync();
            }
        }
    }
}
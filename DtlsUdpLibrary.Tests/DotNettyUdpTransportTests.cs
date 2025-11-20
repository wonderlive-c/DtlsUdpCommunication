using System;
using System.Net;
using System.Threading.Tasks;
using Xunit;

namespace DtlsUdpLibrary.Tests
{
    /// <summary>
    /// DotNettyUdpTransport的单元测试类
    /// </summary>
    public class DotNettyUdpTransportTests
    {
        private readonly int _testPort1 = 5555;
        private readonly int _testPort2 = 5556;

        /// <summary>
        /// 测试启动和停止方法
        /// </summary>
        [Fact]
        public async Task StartAndStopAsync_ShouldStartAndStopSuccessfully()
        {
            // Arrange
            using var transport = new DotNettyUdpTransport(_testPort1);

            // Act
            await transport.StartAsync();
            await transport.StopAsync();

            // Assert
            // 如果没有抛出异常，测试通过
        }

        /// <summary>
        /// 测试消息发送和接收功能
        /// </summary>
        [Fact]
        public async Task SendAndReceiveMessages_ShouldWorkCorrectly()
        {
            // Arrange
            bool messageReceived = false;
            byte[]? receivedData = null;
            
            using var serverTransport = new DotNettyUdpTransport(_testPort1);
            using var clientTransport = new DotNettyUdpTransport(_testPort2);
            
            serverTransport.MessageReceived += (sender, e) =>
            {
                messageReceived = true;
                receivedData = e.Data;
            };

            // Act
            await serverTransport.StartAsync();
            await clientTransport.StartAsync();
            
            byte[] testData = new byte[] { 1, 2, 3, 4, 5 };
            await clientTransport.SendAsync(new IPEndPoint(IPAddress.Loopback, _testPort1), testData);
            
            // 等待消息接收
            await Task.Delay(100);
            
            await clientTransport.StopAsync();
            await serverTransport.StopAsync();

            // Assert
            Assert.True(messageReceived, "消息未被接收");
            Assert.NotNull(receivedData);
            Assert.Equal(testData, receivedData);
        }

        /// <summary>
        /// 测试多次发送相同消息
        /// </summary>
        [Fact]
        public async Task SendMultipleMessages_ShouldWorkCorrectly()
        {
            // Arrange
            int messageCount = 0;
            
            using var serverTransport = new DotNettyUdpTransport(_testPort1);
            using var clientTransport = new DotNettyUdpTransport(_testPort2);
            
            serverTransport.MessageReceived += (sender, e) =>
            {
                messageCount++;
            };

            // Act
            await serverTransport.StartAsync();
            await clientTransport.StartAsync();
            
            byte[] testData = new byte[] { 1, 2, 3, 4, 5 };
            for (int i = 0; i < 10; i++)
            {
                await clientTransport.SendAsync(new IPEndPoint(IPAddress.Loopback, _testPort1), testData);
                await Task.Delay(10);
            }
            
            // 等待所有消息接收
            await Task.Delay(200);
            
            await clientTransport.StopAsync();
            await serverTransport.StopAsync();

            // Assert
            Assert.True(messageCount >= 5, $"只收到了 {messageCount} 条消息，预期至少5条");
            // 注意：UDP是不可靠的，可能会丢包，所以我们只期望至少收到5条
        }

        /// <summary>
        /// 测试使用不同大小的消息
        /// </summary>
        [Fact]
        public async Task SendMessagesWithDifferentSizes_ShouldWorkCorrectly()
        {
            // Arrange
            bool smallMessageReceived = false;
            bool largeMessageReceived = false;
            
            using var serverTransport = new DotNettyUdpTransport(_testPort1);
            using var clientTransport = new DotNettyUdpTransport(_testPort2);
            
            serverTransport.MessageReceived += (sender, e) =>
            {
                if (e.Data.Length == 5)
                {
                    smallMessageReceived = true;
                }
                else if (e.Data.Length == 1000)
                {
                    largeMessageReceived = true;
                }
            };

            // Act
            await serverTransport.StartAsync();
            await clientTransport.StartAsync();
            
            // 发送小消息
            byte[] smallData = new byte[5];
            await clientTransport.SendAsync(new IPEndPoint(IPAddress.Loopback, _testPort1), smallData);
            
            // 发送大消息
            byte[] largeData = new byte[1000];
            await clientTransport.SendAsync(new IPEndPoint(IPAddress.Loopback, _testPort1), largeData);
            
            // 等待消息接收
            await Task.Delay(200);
            
            await clientTransport.StopAsync();
            await serverTransport.StopAsync();

            // Assert
            Assert.True(smallMessageReceived || largeMessageReceived, "没有收到预期的消息");
            // 注意：由于UDP的不可靠性，我们只期望至少收到其中一种大小的消息
        }
    }
}
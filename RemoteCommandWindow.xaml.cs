using System;
using System.Collections.Generic;
using System.Net;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;
using Tempest.Core;

namespace Tempest
{
    /// <summary>
    /// Interaction logic for RemoteCommandWindow.xaml
    /// </summary>
    public partial class RemoteCommandWindow : Window
    {
        private readonly string _sessionId;
        private readonly string _ipAddress;
        private readonly Orchestrator _orchestrator;

        private readonly int _pollInterval = 250; // milliseconds


        internal RemoteCommandWindow(string ipAddress, string sessionId, Orchestrator orchestrator)
        {
            InitializeComponent();

            _sessionId = sessionId;
            _ipAddress = ipAddress;
            _orchestrator = orchestrator;

            Title = $"Remote Terminal - IP {_ipAddress}";
        }

        private async void ReadTextFromTheRemoteHost()
        {
            while(true)
            {
                var readText = await _orchestrator.ReadCommandFromSessionAsync(_sessionId);
                if (!string.IsNullOrEmpty(readText))
                {
                    await Dispatcher.InvokeAsync(() =>
                    {
                        TerminalOutput.AppendText(readText);
                        TerminalOutput.ScrollToEnd();
                    });
                }

                await Task.Delay(_pollInterval);
            }
        }

        private async Task<bool> SendCommandToTheRemoteHost(string command)
        {
            return await _orchestrator.SendCommandToSessionAsync(_sessionId, command);
        }

        public async void Window_Loaded(object sender, RoutedEventArgs e)
        {
            // ReadTextFromTheRemoteHost();
        }

        private async void ReadTextFromRemoteHostOnce()
        {
            await Task.Delay(1000);
            var readText = await _orchestrator.ReadCommandFromSessionAsync(_sessionId);
            TerminalOutput.AppendText(readText);
            TerminalOutput.ScrollToEnd();
        }

        public async void CommandInput_KeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.Enter)
            {
                var command = CommandInput.Text.Trim() + "\n";
                CommandInput.Clear();
                TerminalOutput.AppendText("> " + command);
                var success = await SendCommandToTheRemoteHost(command);
                if (!success)
                {
                    TerminalOutput.AppendText($"[Tempest] Command execution failed on remote host: {command}\n");
                    TerminalOutput.ScrollToEnd();
                }
                ReadTextFromRemoteHostOnce();
            }
        }
    }
}

using CommunityToolkit.Mvvm.Messaging;
using System;
using System.Linq;
using System.Windows;
using System.Windows.Input;
using Tempest.Core;

namespace Tempest;

public record OpenCommandWindowMessage(string IpAddress, string SessionId);

public partial class MainWindow : Window
{
    private Orchestrator? orchestrator;
    private readonly ScanWorkspace workspace = new();
    private bool isBusy;

    public MainWindow()
    {
        InitializeComponent();
        DataContext = workspace;

        WeakReferenceMessenger.Default.Register<OpenCommandWindowMessage>(this, (recipient, message) =>
        {
            OpenCommandWindow(message.IpAddress, message.SessionId);
        });
    }

    private void Window_Loaded(object sender, RoutedEventArgs e) => Log("Wake Up Neo!");

    private async void StartButton_Click(object sender, RoutedEventArgs e)
    {
 
    }

    private async void ExecuteExploitButton_Click(object sender, RoutedEventArgs e)
    {
 
    }

    private async void CaptureButton_Click(object sender, RoutedEventArgs e)
    {
 
    }

    private void OpenCommandWindow(string ipAddress, string sessionId)
    {
        var window = new RemoteCommandWindow(ipAddress, sessionId, orchestrator!)
        { 
            Owner = this 
        };
        window.Show();
    }

    private void Window_MouseLeftButtonDown(object sender, MouseButtonEventArgs e) => DragMove();
    private void CloseButton_Click(object sender, RoutedEventArgs e) => Close();
    private void Log(string message) => logText.Text = message.Replace('\r', ' ').Replace('\n', ' ');
}

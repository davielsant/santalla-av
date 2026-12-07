using System.Windows;
using System.Windows.Threading;

namespace Santalla.App;

public partial class App : Application
{
    private void OnUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        // Un error de la interfaz nunca debe cerrar la aplicación sin informar.
        MessageBox.Show(e.Exception.Message, "Santalla AV — error", MessageBoxButton.OK, MessageBoxImage.Error);
        e.Handled = true;
    }
}

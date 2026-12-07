package securevault.cliente.app;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import javafx.application.Application;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Stage;

/** Punto de entrada de la aplicación JavaFX SecureVault. */
public final class ClienteApp extends Application {
    @Override
    public void start(Stage escenario) throws IOException {
        Parent raiz = FXMLLoader.load(RecursosVista.buscar("acceso.fxml"));
        Scene escena = new Scene(raiz, 1040, 680);
        RecursosVista.aplicarEstilos(escena);

        escenario.setTitle("SecureVault | Cliente seguro");
        escenario.setMinWidth(900);
        escenario.setMinHeight(620);
        escenario.setScene(escena);
        escenario.show();
    }

    public static void main(String[] argumentos) {
        launch(argumentos);
    }
}

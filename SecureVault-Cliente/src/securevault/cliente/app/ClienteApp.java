package securevault.cliente.app;

import java.io.IOException;

import javafx.application.Application;
import javafx.stage.Stage;

public final class ClienteApp extends Application {
    @Override
    public void start(Stage escenario) throws IOException {
        NavegadorCliente.mostrarAcceso(escenario);
    }

    public static void main(String[] argumentos) {
        launch(argumentos);
    }
}

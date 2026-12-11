package securevault.cliente.app;

import java.io.IOException;

import javafx.application.Application;
import javafx.stage.Stage;

import securevault.comun.RegistroOperaciones;

public final class ClienteApp extends Application {
    @Override
    public void start(Stage escenario) throws IOException {
        RegistroOperaciones.iniciar("cliente");
        try {
            NavegadorCliente.mostrarAcceso(escenario);
            RegistroOperaciones.evento("INICIO_CLIENTE", "EXITO");
        } catch (IOException | RuntimeException e) {
            RegistroOperaciones.error("INICIO_CLIENTE", e);
            throw e;
        }
    }

    public static void main(String[] argumentos) {
        launch(argumentos);
    }
}

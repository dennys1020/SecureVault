package securevault.cliente.aplicacion;

import java.io.IOException;
import java.util.logging.Level;
import java.util.logging.Logger;

import javafx.application.Application;
import javafx.stage.Stage;

import securevault.comun.RegistroOperacionesComun;

public final class ClienteAplicacion extends Application {

    private static final Logger REGISTRADOR = Logger.getLogger(ClienteAplicacion.class.getName());
    private static final String NOMBRE_COMPONENTE = "cliente";
    private static final String ACCION_INICIO = "INICIO_CLIENTE";
    private static final String INICIO_EXITOSO = "INICIO_CLIENTE | EXITO";

    @Override
    public void start(Stage escenario) throws IOException {
        RegistroOperacionesComun.iniciar(NOMBRE_COMPONENTE);
        try {
            VentanaManejador.navegarAAcceso(escenario);
            REGISTRADOR.log(Level.INFO, INICIO_EXITOSO);
        } catch (IOException | RuntimeException e) {
            RegistroOperacionesComun.registrarFallo(REGISTRADOR, ACCION_INICIO, e);
            throw e;
        }
    }

    public static void main(String[] argumentos) {
        launch(argumentos);
    }
}

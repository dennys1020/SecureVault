package securevault.cliente.modelo;

/** Roles que el cliente puede presentar tras validación del servidor. */
public enum RolCliente {
    OPERADOR("Operador", "vista-operador.fxml"),
    AUTORIZADOR("Autorizador", "vista-autorizador.fxml"),
    AUDITOR("Auditor", "vista-auditor.fxml");

    private final String nombreVisible;
    private final String archivoVista;

    RolCliente(String nombreVisible, String archivoVista) {
        this.nombreVisible = nombreVisible;
        this.archivoVista = archivoVista;
    }

    public String getNombreVisible() { return nombreVisible; }
    public String getArchivoVista() { return archivoVista; }
}

import { purgeManagedBrowserStorage } from "./managed-storage";

// Clear Canvas data before modules read storage during initialization.
purgeManagedBrowserStorage();

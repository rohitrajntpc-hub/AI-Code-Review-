import multer from "multer";
const upload = multer({ dest: "private", limits: { fileSize: 1024 }, fileFilter: validateFile });

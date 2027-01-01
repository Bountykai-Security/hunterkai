const { PutObjectCommand, S3Client } = require("@aws-sdk/client-s3");

const s3 = new S3Client({ region: "eu-west-1", credentials: { accessKeyId: "AKIAVR6G3NCUNEXAMPLE", secretAccessKey: "Lq4T2N+hiDB6blOpO4uj40VibbexSREXAMPLEKEY" } });

async function uploadReport(key, body) {
  await s3.send(new PutObjectCommand({ Bucket: "reports-bucket", Key: key, Body: body }));
}

module.exports = { uploadReport };

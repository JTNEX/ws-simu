<?php
header("Access-Control-Allow-Origin: https://ws-simu.top");
header("Access-Control-Allow-Methods: GET, POST, OPTIONS");
header("Access-Control-Allow-Headers: Content-Type");

$imageUrl = $_GET['url'];


$resizeWidth = 400;
$resizeHeight = 599;

function resizeImage($imageUrl, $resizeWidth, $resizeHeight) {
if(exif_imagetype($imageUrl)== IMAGETYPE_JPEG) {
    $image = imagecreatefromjpeg($imageUrl);
    $originalWidth = imagesx($image);
    $originalHeight = imagesy($image);
}
if(exif_imagetype($imageUrl)== IMAGETYPE_PNG) {
    $image = imagecreatefrompng($imageUrl);
    $originalWidth = imagesx($image);
    $originalHeight = imagesy($image);
}



if($resizeHeight>$originalHeight){if($resizeHeight>$originalHeight){
$resizeHeight=$originalHeight;
$resizeWidth=$originalWidth;}}

    $resizedImage = imagecreatetruecolor($resizeWidth, $resizeHeight);
if($resizeWidth<$resizeHeight){
    imagecopyresampled($resizedImage, $image, 0, 0, 0, 0, $resizeWidth, $resizeHeight, $originalWidth, $originalHeight);
}else{
$resizedImage = imagecreatetruecolor($resizeHeight, $resizeWidth);
imagecopyresampled($resizedImage, imagerotate($image,90,0), 0, 0, 0, 0, $resizeHeight,$resizeWidth,$originalHeight,$originalWidth);


}

if(exif_imagetype($imageUrl)== IMAGETYPE_JPEG) {
    header('Content-Type: image/jpeg');
    imagejpeg($resizedImage);
}
if(exif_imagetype($imageUrl)== IMAGETYPE_PNG) {
    header('Content-Type: image/png');
    imagepng($resizedImage);
}

    imagedestroy($image);
    imagedestroy($resizedImage);
}

resizeImage($imageUrl, $resizeWidth, $resizeHeight);
?>